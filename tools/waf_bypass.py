"""WAF / security-control probe + adaptive bypass tool (`waf`).

For authorized engagements. Run early in a scan: it fires a few benign attack
canaries at an in-scope parameter, decides whether a protective control is
dropping attack traffic, fingerprints the vendor, then searches for a working
bypass at two levels:

  1. request-level  -- evasion.send_adaptive (trusted-IP headers, UA rotation,
                       XHR/Referer shaping). A win is stored on the scope as
                       `bypass_headers`, so tools/http_headers.build_headers()
                       feeds it to every subsequent tool automatically.
  2. payload-level  -- re-encode the canary via payloads/mutators so the byte
                       pattern dodges the signature. A win flips `scope.evasion`
                       on, so the injection tools expand every payload.

If a control is present but NO bypass is found, that is reported clearly (the
scan can still run, but the client should whitelist the tester or relax the
WAF for the engagement). Scope is enforced on every request.
"""
from __future__ import annotations

from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from core.safe_http import make_client

from evasion.waf import fingerprint_waf, is_block_response
from evasion.bypass import send_adaptive
from tools.http_headers import build_headers

try:
    from payloads import mutators
except Exception:  # pragma: no cover
    mutators = None


class WAFBypassTool:
    name = "waf"

    # Non-destructive canaries that reliably trip common WAF rule sets.
    CANARIES = [
        ("xss", "<script>alert(1)</script>"),
        ("sqli", "' OR '1'='1' -- -"),
        ("lfi", "../../../../../../etc/passwd"),
        ("cmdi", ";cat /etc/passwd"),
    ]

    def __init__(self, scope):
        self.scope = scope

    def _build_url(self, url, parameter, value):
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        params[parameter] = value
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                           parsed.params, urlencode(params, doseq=True), parsed.fragment))

    def _pick_param(self, url, parameter):
        if parameter:
            return parameter
        q = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
        return next(iter(q), "q")

    async def execute(self, url, parameter=None, **kwargs):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        param = self._pick_param(url, parameter)
        headers = build_headers(self.scope)
        result = {
            "success": True, "candidate": False, "validated": False,
            "category": "waf", "url": url, "parameter": param,
            "waf": None, "control_present": False, "attacks_blocked": False,
            "bypass_found": False, "bypass_level": None, "technique": None,
            "bypass_headers": {}, "working_payload": None, "evidence": [],
        }

        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True,
                                         headers=headers, verify=False) as client:
                # ---- baseline (benign) ----
                try:
                    base = await client.get(self._build_url(url, param, "cybrient_benign_1"))
                    base_blocked, _ = is_block_response(base.status_code, base.headers, base.text)
                    waf = fingerprint_waf(dict(base.headers), list(base.cookies.keys()), base.text)
                    result["waf"] = waf
                except Exception as e:
                    return {"success": False, "error": f"baseline failed: {e}"}

                # ---- attack canaries ----
                blocked_canary = None
                for cat, payload in self.CANARIES:
                    try:
                        r = await client.get(self._build_url(url, param, payload))
                    except Exception:
                        continue
                    blk, reason = is_block_response(r.status_code, r.headers, r.text)
                    if not result["waf"]:
                        result["waf"] = fingerprint_waf(dict(r.headers),
                                                        list(r.cookies.keys()), r.text)
                    if blk and not base_blocked:
                        result["attacks_blocked"] = True
                        result["evidence"].append(
                            {"category": cat, "payload": payload, "reason": reason,
                             "status": r.status_code})
                        if blocked_canary is None:
                            blocked_canary = (cat, payload)

                result["control_present"] = bool(result["waf"] or result["attacks_blocked"])

                if not result["attacks_blocked"]:
                    result["reason"] = (
                        "Attack traffic is NOT being blocked"
                        + (f" (control fingerprinted: {result['waf']})" if result["waf"]
                           else " (no WAF fingerprinted)")
                        + " — scanner can proceed normally.")
                    return result

                result["candidate"] = True
                cat, payload = blocked_canary

                # ---- bypass attempt #1: request-level (headers) ----
                attack_url = self._build_url(url, param, payload)
                r, meta = await send_adaptive(client, "GET", attack_url, self.scope)
                if meta.get("bypassed") and r is not None:
                    result["bypass_found"] = True
                    result["validated"] = True
                    result["bypass_level"] = "request"
                    result["technique"] = meta.get("technique")
                    result["bypass_headers"] = meta.get("headers", {})
                    # persist so every later tool inherits the bypass
                    self.scope.bypass_headers = dict(meta.get("headers", {}))
                    self.scope.waf = result["waf"]

                # ---- bypass attempt #2: payload-level (encoding) ----
                if not result["bypass_found"] and mutators is not None:
                    try:
                        variants = mutators.mutate(payload, cat, max_variants=24)
                    except Exception:
                        variants = []
                    for v in variants:
                        if v == payload:
                            continue
                        try:
                            rr = await client.get(self._build_url(url, param, v))
                        except Exception:
                            continue
                        blk, _ = is_block_response(rr.status_code, rr.headers, rr.text)
                        if not blk:
                            result["bypass_found"] = True
                            result["validated"] = True
                            result["bypass_level"] = "payload"
                            result["technique"] = "payload-encoding (mutator)"
                            result["working_payload"] = v
                            break

                # Enabling evasion helps injection tools regardless of level.
                if result["bypass_found"]:
                    self.scope.evasion = True
                    self.scope.waf = result["waf"]

                result["reason"] = (
                    f"{result['waf'] or 'A security control'} is blocking attack traffic; "
                    + (f"bypassed at {result['bypass_level']} level via "
                       f"{result['technique']} — evasion enabled for the rest of the scan."
                       if result["bypass_found"]
                       else "NO automatic bypass found — ask the client to whitelist the "
                            "tester IP or relax the WAF for this engagement.")
                )
        except Exception as e:
            return {"success": False, "error": str(e)}

        return result
