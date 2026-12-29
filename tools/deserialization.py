"""Insecure deserialization surface tool (URL-level).

Black-box inference in two steps:
  1. Scan client-controlled inputs (cookies + response Set-Cookie + reflected
     params) for serialized-object blobs (Java/PHP/Python/.NET/Ruby/Node).
  2. If a blob is found in a cookie, send a corrupted copy and watch for a
     deserialization-stack error — strong confirmation the value is unpickled
     server-side.
"""
from core.safe_http import make_client
from payloads import deserialization as P


def _scan_for_blobs(text: str) -> list:
    """Return [(platform, signature)] for serialized markers in text."""
    hits = []
    for platform, sigs in P.SERIALIZED_SIGNATURES.items():
        for sig in sigs:
            if sig and sig in text:
                if platform == "php":
                    # Require structural chars to avoid matching 'a:' in prose.
                    if not all(ch in text for ch in P.PHP_STRUCTURAL):
                        continue
                hits.append((platform, sig if sig.isprintable() else repr(sig)))
    return hits


class DeserializationTool:
    name = "deserialization"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url, **kwargs):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            req_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie

        detected = False
        validated = False
        evidence = []
        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True,
                                         headers=req_headers) as client:
                try:
                    r = await client.get(url)
                except Exception as e:
                    return {"success": False, "error": str(e)}

                # Gather client-controlled / client-visible surfaces.
                cookie_jar = {k: v for k, v in r.cookies.items()}
                set_cookie = " ".join(r.headers.get_list("set-cookie")) \
                    if hasattr(r.headers, "get_list") else r.headers.get("set-cookie", "")
                body = r.text

                scan_text = " ".join([set_cookie, body] + list(cookie_jar.values()))
                blobs = _scan_for_blobs(scan_text)
                if blobs:
                    detected = True
                    for platform, sig in blobs[:5]:
                        evidence.append({"platform": platform, "signature": sig,
                                         "where": "cookie/response"})

                # Confirmation: corrupt a suspicious cookie and look for a
                # deserialization error.
                for cname, cval in cookie_jar.items():
                    if not any(sig in cval for sigs in P.SERIALIZED_SIGNATURES.values()
                               for sig in sigs if sig):
                        continue
                    corrupted = cval[:-2] + "AA" if len(cval) > 4 else "AAAA"
                    try:
                        r2 = await client.get(url, cookies={cname: corrupted})
                    except Exception:
                        continue
                    low = r2.text.lower()
                    err = next((s for s in P.ERROR_SIGNATURES if s in low), None)
                    if err:
                        validated = True
                        evidence.append({"platform": "confirmed", "signature": err,
                                         "where": f"cookie:{cname} (corrupted)"})
                        break
        except Exception as e:
            return {"success": False, "error": str(e)}

        reason = "No serialized objects found in client-controlled inputs"
        if validated:
            reason = "Corrupting a serialized cookie triggered a deserialization error — insecure deserialization"
        elif detected:
            plats = ", ".join(sorted({e["platform"] for e in evidence}))
            reason = f"Client-controlled serialized object detected ({plats}) — deserialization surface"

        return {
            "success": True,
            "candidate": detected,
            "validated": validated,
            "category": "deserialization",
            "url": url,
            "evidence": evidence,
            "reason": reason,
        }
