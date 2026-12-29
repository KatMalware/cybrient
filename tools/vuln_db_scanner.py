"""Known-CVE scanner (2016 -> present) — native, offline, no nuclei needed.

Drives vulndb/ (the curated CVE catalog + matching engine):
  1. Fingerprints the target once and version-matches it against the catalog.
  2. Runs the catalog's safe, non-destructive active probes (path-read
     traversal, surface signatures, Next.js middleware-bypass check).

Confidence is reported honestly:
  * path_read / nextjs_mw_bypass that self-confirm  -> validated, high
  * version in the affected range                   -> potential, medium
  * endpoint/product surface signature present      -> potential, low

Emits the same `cve_findings` shape as tools/cve_scanner.py so the agents and
reports consume it unchanged.
"""
from __future__ import annotations

import asyncio
from urllib.parse import urlparse, urljoin

from core.safe_http import make_client

from tools.fingerprint import fingerprint_response
from tools.http_headers import build_headers
from vulndb import engine as vdb


class VulnDBScanTool:
    name = "vuln_db"

    # Confirming methods -> validated=True, high confidence.
    _CONFIRMING = {"path_read", "nextjs_mw_bypass"}

    def __init__(self, scope):
        self.scope = scope

    # ------------------------------------------------------------------
    def _origin(self, url: str) -> str:
        p = urlparse(url)
        return f"{p.scheme}://{p.netloc}"

    def _req_headers(self):
        try:
            return build_headers(self.scope)
        except Exception:
            return {}

    def _is_catchall(self, response) -> bool:
        """True if this response is just the target's catch-all / soft-404 page."""
        catchall = getattr(self.scope, "catchall", None)
        if catchall is None:
            return False
        try:
            return catchall.matches(
                response.status_code, response.text or "",
                response.headers.get("content-type", ""))
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Active probe runners (all GET, non-destructive, scope-gated)
    # ------------------------------------------------------------------
    async def _probe_path_read(self, client, origin, det):
        target = urljoin(origin + "/", det["path"].lstrip("/"))
        if not self.scope.is_allowed(target):
            return None
        try:
            r = await client.get(target)
        except Exception:
            return None
        if self._is_catchall(r):
            return None
        body = r.text or ""
        sig = next((s for s in det.get("signatures", []) if s in body), None)
        if sig:
            return {"matched_at": target, "signature": sig,
                    "status": r.status_code}
        return None

    async def _probe_path_signature(self, client, origin, det):
        target = urljoin(origin + "/", det["path"].lstrip("/"))
        if not self.scope.is_allowed(target):
            return None
        try:
            r = await client.get(target)
        except Exception:
            return None
        # A catch-all / SPA returns the same 200 page for this path; any signature
        # "matched" in it (or in generic headers like etag/x-vercel-id) is noise,
        # not evidence the real product is exposed. Suppress it.
        if self._is_catchall(r):
            return None
        status_ok = (not det.get("status_in")) or (r.status_code in det["status_in"])
        if not status_ok:
            return None
        blob = (" ".join(f"{k}:{v}" for k, v in r.headers.items())
                + " " + (r.text or "")[:5000]).lower()
        sig = next((s for s in det.get("signatures", []) if s.lower() in blob), None)
        if sig:
            return {"matched_at": target, "signature": sig,
                    "status": r.status_code}
        return None

    async def _probe_nextjs_mw(self, client, origin, url, det):
        """CVE-2025-29927: if the unauthenticated request is redirected/denied
        but the same request carrying x-middleware-subrequest returns 200, the
        middleware (auth) was bypassed."""
        if not self.scope.is_allowed(url):
            return None
        try:
            # Must NOT follow redirects: the gate itself is the 3xx/401/403.
            base = await client.get(url, follow_redirects=False)
        except Exception:
            return None
        # Only meaningful when the plain request looks gated.
        if base.status_code not in (301, 302, 303, 307, 308, 401, 403):
            return None
        hdr = det.get("header", "x-middleware-subrequest")
        for val in det.get("values", ["middleware"]):
            try:
                r = await client.get(url, headers={hdr: val},
                                     follow_redirects=False)
            except Exception:
                continue
            if r.status_code == 200:
                return {"matched_at": url, "status": r.status_code,
                        "signature": f"{hdr}: {val} flipped {base.status_code}->200"}
        return None

    async def _run_active(self, client, origin, url, cve):
        det = cve.get("detect", {})
        method = det.get("method")
        if method == "path_read":
            ev = await self._probe_path_read(client, origin, det)
        elif method == "path_signature":
            ev = await self._probe_path_signature(client, origin, det)
        elif method == "nextjs_mw_bypass":
            ev = await self._probe_nextjs_mw(client, origin, url, det)
        else:
            return None
        if not ev:
            return None
        confirming = method in self._CONFIRMING
        return self._finding(cve, "active", ev,
                             validated=confirming,
                             confidence="high" if confirming else "low",
                             extra=ev)

    # ------------------------------------------------------------------
    def _finding(self, cve, detection, ev, validated, confidence, extra=None):
        f = {
            "cve_id": cve["id"],
            "name": cve.get("title", cve["id"]),
            "severity": (cve.get("severity") or "high").lower(),
            "cwe": cve.get("cwe", ""),
            "owasp": cve.get("owasp", ""),
            "cvss": cve.get("cvss"),
            "year": cve.get("year"),
            "product": cve.get("product", ""),
            "detection": detection,
            "validated": validated,
            "confidence": confidence,
            "matched_at": (extra or {}).get("matched_at", ""),
            "description": cve.get("title", ""),
            "reference": [cve["ref"]] if cve.get("ref") else [],
        }
        if extra and extra.get("signature"):
            f["signature"] = extra["signature"]
        return f

    # ------------------------------------------------------------------
    async def execute(self, url, timeout: int = 120, **kwargs):
        if self.scope is not None and not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        origin = self._origin(url)
        headers = self._req_headers()
        # Ensure a catch-all fingerprint exists before surface-signature probes
        # run, so a SPA's generic 200 page can't masquerade as an exposed product.
        try:
            from recon import baseline as _baseline
            await _baseline.ensure(self.scope, url, headers)
        except Exception:
            pass
        catalog_size = len(vdb.load_catalog())
        cve_findings = []
        technologies = {}

        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True,
                                         headers=headers, verify=False) as client:
                # ---- 1. fingerprint + version match ----
                try:
                    r = await client.get(url)
                    cookie_names = list(r.cookies.keys())
                    try:
                        for sc in r.headers.get_list("set-cookie"):
                            cookie_names.append(sc.split("=", 1)[0].strip())
                    except Exception:
                        pass
                    technologies = fingerprint_response(
                        dict(r.headers), cookie_names, r.text)
                except Exception:
                    technologies = {}

                for cve in vdb.match_fingerprint(technologies):
                    cve_findings.append(self._finding(
                        cve, "version",
                        {"matched_at": url},
                        validated=False, confidence="medium",
                        extra={"matched_at": url},
                    ))
                    cve_findings[-1]["detected_version"] = cve.get("detected_version")

                # ---- 2. active probes (concurrent, bounded) ----
                # Premium / deep-only: standard scans do version matching only
                # (passive); active probes are part of the deep tier. --evasion
                # also unlocks them.
                deep = (getattr(self.scope, "scan_mode", "standard") == "deep"
                        or getattr(self.scope, "evasion", False))
                if deep:
                    sem = asyncio.Semaphore(10)

                    async def _guarded(cve):
                        async with sem:
                            try:
                                return await asyncio.wait_for(
                                    self._run_active(client, origin, url, cve),
                                    timeout=7)
                            except Exception:
                                return None

                    probes = [_guarded(c) for c in vdb.active_probes()]
                    for res in await asyncio.gather(*probes, return_exceptions=True):
                        if isinstance(res, dict):
                            cve_findings.append(res)
        except Exception as exc:
            return {"success": False, "candidate": False, "error": str(exc)}

        # De-dup by CVE id (a CVE could match both by version and probe).
        seen, deduped = set(), []
        for f in cve_findings:
            if f["cve_id"] in seen:
                continue
            seen.add(f["cve_id"])
            deduped.append(f)

        confirmed = sum(1 for f in deduped if f["validated"])
        count = len(deduped)
        summary = ", ".join(
            f"{t}" + (f" {d['version']}" if d.get("version") else "")
            for t, d in technologies.items()) or "none"
        return {
            "success": True,
            "candidate": count > 0,
            "validated": confirmed > 0,
            "category": "cve",
            "url": url,
            "technologies": technologies,
            "cve_findings": deduped,
            "count": count,
            "confirmed": confirmed,
            "catalog_size": catalog_size,
            "templates_tested": catalog_size,  # alias for existing report code
            "reason": (
                f"{count} known-CVE match(es) ({confirmed} actively confirmed) "
                f"against {catalog_size} catalogued CVEs; stack: {summary}"
                if count else
                f"No known-CVE match against {catalog_size} catalogued CVEs "
                f"(stack: {summary})"
            ),
        }
