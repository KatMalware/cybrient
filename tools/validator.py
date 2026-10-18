from urllib.parse import urlparse


class ValidatorTool:

    name = "validate"

    def __init__(self, scope):
        self.scope = scope

    async def execute(
        self,
        url=None,
        status_code=None,
        content_type=None,
        body_preview="",
        mode=None
    ):

        # =====================================================
        # SUMMARY MODE
        # =====================================================

        if mode == "summarize":

            return {
                "success": True,
                "type": "validation_summary",
                "summary": (
                    "Collected reconnaissance and "
                    "read-only API observations."
                ),
                "candidate": False
            }

        # =====================================================
        # URL VALIDATION
        # =====================================================

        if not url:
            return {
                "success": False,
                "error": "url is required"
            }

        if not self.scope.is_allowed(url):
            return {
                "success": False,
                "error": "URL outside scope",
                "url": url
            }

        parsed = urlparse(url)

        signals = []

        if status_code is not None:

            if status_code == 200:
                signals.append(
                    "successful_response"
                )

            elif status_code >= 500:
                signals.append(
                    "server_error"
                )

            elif status_code in (401, 403):
                signals.append(
                    "authorization_required"
                )

            elif status_code == 404:
                signals.append(
                    "not_found"
                )

        if content_type:

            lowered = content_type.lower()

            if "json" in lowered:
                signals.append(
                    "json_response"
                )

            elif "html" in lowered:
                signals.append(
                    "html_response"
                )

        return {
            "success": True,
            "type": "validation_result",
            "url": url,
            "path": parsed.path,
            "signals": signals,
            "candidate": False
        }
