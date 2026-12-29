"""XXE (XML External Entity) tool.

POSTs crafted XML documents to the target and looks for leaked file contents
(high confidence) or XML-parser error signatures (indicates XML is parsed, so
the surface is reachable). URL-level tool — no parameter required.
"""
from core.safe_http import make_client
from payloads import xxe as P


class XXETool:
    name = "xxe"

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
            async with make_client(self.scope, timeout=10, follow_redirects=True,
                                         headers=req_headers) as client:
                for payload in P.PAYLOADS:
                    for ctype in P.CONTENT_TYPES:
                        try:
                            r = await client.post(
                                url, content=payload.encode(),
                                headers={"Content-Type": ctype},
                            )
                        except Exception:
                            continue
                        body = r.text
                        low = body.lower()

                        # High-confidence: file contents or our echoed entity.
                        file_hit = next((s for s in P.FILE_SIGNATURES if s.lower() in low), None)
                        marker_hit = P.MARKER in body
                        if file_hit or marker_hit:
                            detected = True
                            validated = True
                            evidence.append({
                                "content_type": ctype,
                                "signal": "file_disclosure" if file_hit else "entity_echo",
                                "signature": file_hit or P.MARKER,
                            })
                            break

                        # Lower-confidence: XML parser error — surface is live.
                        err = next((s for s in P.ERROR_SIGNATURES if s in low), None)
                        if err and not detected:
                            detected = True
                            evidence.append({
                                "content_type": ctype,
                                "signal": "xml_parser_error",
                                "signature": err,
                            })
                    if validated:
                        break
        except Exception as e:
            return {"success": False, "error": str(e)}

        reason = "No XXE indicators detected"
        if validated:
            reason = f"XXE confirmed — {evidence[0]['signal']} ('{evidence[0]['signature']}')"
        elif detected:
            reason = f"XML parsing detected ({evidence[0]['signature']}) — XXE surface reachable"

        return {
            "success": True,
            "candidate": detected,
            "validated": validated,
            "category": "xxe",
            "url": url,
            "evidence": evidence,
            "reason": reason,
        }
