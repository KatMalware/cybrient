"""Host header injection / password-reset poisoning tool."""
from core.safe_http import make_client
from payloads import host_header as P


class HostHeaderTool:
    name = "host_header"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url, parameter=None):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        base_headers = {}
        if getattr(self.scope, "cookie", None):
            base_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie

        detected = False
        reflections = []
        try:
            async with make_client(self.scope, timeout=8, follow_redirects=False) as client:
                for vec in P.VECTORS:
                    h = dict(base_headers)
                    h.update(vec)
                    try:
                        r = await client.get(url, headers=h)
                    except Exception as e:
                        reflections.append({"vector": vec, "error": str(e)})
                        continue
                    location = r.headers.get("location", "")
                    body_hit = P.EVIL_HOST in r.text
                    loc_hit = P.EVIL_HOST in location
                    if body_hit or loc_hit:
                        detected = True
                        reflections.append({"vector": vec, "in_body": body_hit,
                                            "in_location": loc_hit, "status": r.status_code})
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {
            "success": True,
            "candidate": detected,
            "validated": detected,
            "category": "host_header",
            "url": url,
            "reflections": reflections,
            "reason": ("Attacker-controlled Host reflected into response/redirect"
                       if detected else "No host header injection detected"),
        }
