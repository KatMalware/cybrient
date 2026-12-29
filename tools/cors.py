"""CORS misconfiguration tool."""
from core.safe_http import make_client
from payloads import cors as P


class CORSTool:
    name = "cors"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url, parameter=None):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            req_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie

        detected = False
        issues = []
        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True) as client:
                for origin, desc in P.TEST_ORIGINS:
                    h = dict(req_headers)
                    h["Origin"] = origin
                    try:
                        r = await client.get(url, headers=h)
                    except Exception as e:
                        issues.append({"origin": origin, "error": str(e)})
                        continue
                    acao = r.headers.get("access-control-allow-origin", "")
                    acac = r.headers.get("access-control-allow-credentials", "").lower()
                    reflects = (acao == origin) or (origin == "null" and acao == "null") or acao == "*"
                    risky = reflects and (acac == "true" or acao == "*")
                    if reflects:
                        issues.append({"origin": origin, "desc": desc, "acao": acao,
                                       "credentials": acac, "risky": risky})
                        if risky:
                            detected = True
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {
            "success": True,
            "candidate": detected,
            "validated": detected,
            "category": "cors",
            "url": url,
            "issues": issues,
            "reason": ("Origin reflected with credentials allowed (exploitable CORS)"
                       if detected else "No exploitable CORS misconfiguration detected"),
        }
