from core.safe_http import make_client
import re
from urllib.parse import urljoin
from urllib.parse import  urlparse

class AnalyzerTool:

    name = "analyze"

    def __init__(self, scope=None):
        self.scope = scope

    async def execute(self, url=None, content=None):

        if not url and not content:
            return {
                "success": False,
                "error": "url or content is required"
            }

        result = {
            "success": True,
            "url": url,
            "urls": [],
            "api_endpoints": [],
            "parameters": [],
            "interesting_patterns": []
        }

        # ---------------------------------
        # If URL is provided, fetch it
        # ---------------------------------

        if url and not content:

            try:

                async with make_client(self.scope, 
                    timeout=10,
                    follow_redirects=True
                ) as client:

                    response = await client.get(url)

                    content = response.text

                    result["status_code"] = response.status_code

            except Exception as e:

                return {
                    "success": False,
                    "url": url,
                    "error": str(e)
                }

        if not content:
            return result

        # ---------------------------------
        # Extract URLs
        # ---------------------------------

        url_patterns = re.findall(
            r"""["'](https?://[^"' ]+|/[^"' ]+)["']""",
            content
        )

        for found in url_patterns:

            if url:
                absolute = urljoin(url, found)
            else:
                absolute = found

            if absolute not in result["urls"]:
                result["urls"].append(absolute)

        # ---------------------------------
        # Extract API-looking endpoints
        # ---------------------------------

        api_patterns = re.findall(
            r"""["']([^"']*/api(?:/[^"']*)?)["']""",
            content,
            re.IGNORECASE
        )

        for endpoint in api_patterns:

            if url:
               endpoint = urlparse(endpoint).path      

            if endpoint not in result["api_endpoints"]:
                result["api_endpoints"].append(endpoint)

        # ---------------------------------
        # Extract query parameters
        # ---------------------------------

        parameters = re.findall(
            r"""[?&]([A-Za-z_][A-Za-z0-9_-]*)=""",
            content
        )

        for parameter in parameters:

            if parameter not in result["parameters"]:
                result["parameters"].append(parameter)

        # ---------------------------------
        # Interesting security-related code
        # ---------------------------------

        patterns = {
            "fetch": r"\bfetch\s*\(",
            "xmlhttprequest": r"\bXMLHttpRequest\b",
            "innerHTML": r"\binnerHTML\b",
            "outerHTML": r"\bouterHTML\b",
            "eval": r"\beval\s*\(",
            "localStorage": r"\blocalStorage\b",
            "sessionStorage": r"\bsessionStorage\b",
            "document.cookie": r"\bdocument\.cookie\b"
        }

        for name, pattern in patterns.items():

            if re.search(
                pattern,
                content,
                re.IGNORECASE
            ):
                result["interesting_patterns"].append(name)

        return result
