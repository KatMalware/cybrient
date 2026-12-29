"""GraphQL introspection-exposure tool."""
from urllib.parse import urljoin, urlparse
import json as _json
from core.safe_http import make_client
from payloads import graphql as P


class GraphQLTool:
    name = "graphql"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url, parameter=None):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        req_headers = {"Content-Type": "application/json"}
        if getattr(self.scope, "cookie", None):
            req_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie

        detected = False
        found = []
        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True) as client:
                for ep in P.ENDPOINTS:
                    target = urljoin(base + "/", ep.lstrip("/"))
                    if not self.scope.is_allowed(target):
                        continue
                    try:
                        r = await client.post(target, headers=req_headers,
                                              content=_json.dumps({"query": P.INTROSPECTION_QUERY}))
                    except Exception:
                        continue
                    body = r.text
                    introspection = ("__schema" in body and "queryType" in body)
                    graphql_present = any(s in body for s in P.SIGNATURES)
                    if introspection:
                        detected = True
                        found.append({"endpoint": target, "introspection": True, "status": r.status_code})
                    elif graphql_present and r.status_code < 500:
                        found.append({"endpoint": target, "introspection": False,
                                      "graphql_detected": True, "status": r.status_code})
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {
            "success": True,
            "candidate": detected,
            "validated": detected,
            "category": "graphql",
            "url": url,
            "endpoints": found,
            "reason": ("GraphQL introspection enabled (schema disclosure)"
                       if detected else "No GraphQL introspection exposure detected"),
        }
