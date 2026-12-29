from core.safe_http import make_client

from scope.manager import ScopeManager


class HTTPTool:

    name = "http_request"

    def __init__(self, scope: ScopeManager):
        self.scope = scope

    async def execute(
        self,
        url: str,
        method: str = "GET"
    ):
        # Scope check
        if not self.scope.is_allowed(url):
            return {
                "success": False,
                "error": "URL is outside the allowed scope",
                "url": url
            }

        method = method.upper()

        # Keep this inspection tool read-only for now
        if method != "GET":
            return {
                "success": False,
                "error": "Only GET inspection is enabled in this stage",
                "url": url,
                "method": method
            }

        try:

            from tools.http_headers import build_headers

            async with make_client(self.scope, 
                timeout=10,
                follow_redirects=False,
                headers=build_headers(self.scope),
            ) as client:

                response = await client.get(url)

            return {
                "success": True,
                "url": str(response.url),
                "method": method,
                "status_code": response.status_code,
                "content_type": response.headers.get(
                    "content-type",
                    ""
                ),
                "content_length": len(
                    response.content
                ),
                "headers": {
                    "server": response.headers.get(
                        "server"
                    ),
                    "content-type": response.headers.get(
                        "content-type"
                    ),
                    "location": response.headers.get(
                        "location"
                    )
                },
                "body_preview": response.text[:2000]
            }

        except Exception as e:

            return {
                "success": False,
                "url": url,
                "method": method,
                "error": str(e)
            }
