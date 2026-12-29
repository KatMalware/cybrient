"""Clickjacking (missing framing protection) tool."""
from core.safe_http import make_client
from payloads import clickjacking as P


class ClickjackingTool:
    name = "clickjacking"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url, parameter=None):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            req_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie

        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True,
                                         headers=req_headers) as client:
                r = await client.get(url)
        except Exception as e:
            return {"success": False, "error": str(e)}

        xfo = r.headers.get("x-frame-options", "").lower()
        csp = r.headers.get("content-security-policy", "").lower()
        has_csp_fa = P.CSP_FRAME_DIRECTIVE in csp
        framable = (not xfo) and (not has_csp_fa)
        is_html = "text/html" in r.headers.get("content-type", "").lower()
        detected = framable and is_html

        return {
            "success": True,
            "candidate": detected,
            "validated": detected,
            "category": "clickjacking",
            "url": url,
            "x_frame_options": xfo or None,
            "csp_frame_ancestors": has_csp_fa,
            "reason": ("Page is framable: no X-Frame-Options and no CSP frame-ancestors"
                       if detected else "Framing protection present or non-HTML response"),
        }
