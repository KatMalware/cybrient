"""Technology fingerprinting tool.

Identifies server, language, framework, CMS, CDN and frontend stack from an
HTTP response's headers, Set-Cookie names and body. `fingerprint_response()` is
a pure function (easy to test and reusable by the recon agent); `FingerprintTool`
fetches the URL and wraps it in the standard tool interface.
"""
import re
from core.safe_http import make_client

from payloads.fingerprints import (
    HEADER_SIGNATURES, COOKIE_SIGNATURES, BODY_SIGNATURES,
)

# Precompile the regex-bearing signatures once.
_HEADER_SIGS = [
    (tech, cat, hdr.lower(), re.compile(rx, re.I) if rx else None)
    for (tech, cat, hdr, rx) in HEADER_SIGNATURES
]
_COOKIE_SIGS = [
    (tech, cat, re.compile(rx, re.I))
    for (tech, cat, rx) in COOKIE_SIGNATURES
]
_BODY_SIGS = [
    (tech, cat, re.compile(rx, re.I))
    for (tech, cat, rx) in BODY_SIGNATURES
]


def _add(techs, tech, category, signal, version=None):
    entry = techs.setdefault(tech, {"category": category, "version": None, "evidence": []})
    if version and not entry["version"]:
        entry["version"] = version
    if signal not in entry["evidence"]:
        entry["evidence"].append(signal)


def fingerprint_response(headers: dict, cookie_names=None, body: str = "") -> dict:
    """Return {tech: {category, version, evidence[]}} from response signals."""
    techs: dict = {}
    # Normalise headers to a lowercase-key dict of string values.
    norm_headers = {}
    for k, v in (headers or {}).items():
        norm_headers[str(k).lower()] = str(v)

    # --- Headers ---
    for tech, cat, hdr, rx in _HEADER_SIGS:
        if hdr in norm_headers:
            val = norm_headers[hdr]
            if rx is None:
                _add(techs, tech, cat, f"header:{hdr}")
            else:
                m = rx.search(val)
                if m:
                    version = m.group(1) if m.groups() else None
                    _add(techs, tech, cat, f"header:{hdr}={val[:60]}", version)

    # --- Cookies ---
    for name in (cookie_names or []):
        for tech, cat, rx in _COOKIE_SIGS:
            if rx.search(str(name)):
                _add(techs, tech, cat, f"cookie:{name}")

    # --- Body ---
    if body:
        sample = body[:300_000]
        for tech, cat, rx in _BODY_SIGS:
            m = rx.search(sample)
            if m:
                version = m.group(1) if m.groups() else None
                _add(techs, tech, cat, "body-signature", version)

    return techs


class FingerprintTool:
    name = "fingerprint"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url, **kwargs):
        if not self.scope.is_allowed(url):
            return {"success": False, "category": "fingerprint",
                    "reason": "URL outside scope"}

        from tools.http_headers import build_headers
        req_headers = build_headers(self.scope)

        try:
            async with make_client(self.scope, timeout=12, follow_redirects=True,
                                         headers=req_headers) as client:
                r = await client.get(url)
        except Exception as e:
            return {"success": False, "category": "fingerprint", "reason": str(e)}

        cookie_names = list(r.cookies.keys())
        # Also pull names straight from Set-Cookie headers (httpx may drop some).
        try:
            for sc in r.headers.get_list("set-cookie"):
                cookie_names.append(sc.split("=", 1)[0].strip())
        except Exception:
            pass

        techs = fingerprint_response(dict(r.headers), cookie_names, r.text)

        summary = ", ".join(
            f"{t}" + (f" {d['version']}" if d.get("version") else "")
            for t, d in techs.items()
        ) or "none identified"

        return {
            "success": True,
            "candidate": False,
            "validated": False,
            "category": "fingerprint",
            "url": url,
            "technologies": techs,
            "evidence": [{"tech": t, **d} for t, d in techs.items()],
            "reason": f"Technologies: {summary}",
        }
