import re
from urllib.parse import (
    urlparse,
    parse_qsl,
    urlencode,
    urlunparse,
    urljoin,
)

from core.safe_http import make_client


class OpenRedirectTool:
    """Detect open redirect vulnerabilities by injecting
    external URLs into URL-like parameters and checking
    for 3xx redirect to attacker-controlled domain."""

    name = "open_redirect"

    REDIRECT_PAYLOADS = [
        "https://evil.com",
        "//evil.com",
        "/\\evil.com",
        "https://evil.com/%2f..",
        "////evil.com",
        "https:evil.com",
    ]

    REDIRECT_PARAMS = [
        "url", "redirect", "redirect_url", "redirect_uri",
        "return", "return_url", "returnTo", "next",
        "goto", "target", "dest", "destination",
        "rurl", "continue", "forward", "out",
    ]

    # Marker domain injected in every payload. A real open redirect sends the
    # browser TO this host; merely echoing it inside a same-origin ?url= query
    # string is not a redirect (that was the old false-positive).
    ATTACKER_HOST = "evil.com"

    def __init__(self, scope):
        self.scope = scope

    def _redirects_to_attacker(self, request_url: str, location: str) -> bool:
        """True only if the Location header actually navigates to the attacker
        host. Resolves Location the way a browser would (relative to the request
        URL, backslashes treated as slashes, 'https:evil.com' as a full URL) and
        compares the RESULTING host — not a naive substring match."""
        if not location:
            return False
        loc = location.strip().replace("\\", "/")
        # Browsers read 'https:evil.com' as 'https://evil.com'.
        m = re.match(r"^(https?):(?!//)(.+)$", loc, re.IGNORECASE)
        if m:
            loc = f"{m.group(1)}://{m.group(2)}"
        try:
            target_host = (urlparse(urljoin(request_url, loc)).hostname or "").lower()
        except Exception:
            return False
        return (
            target_host == self.ATTACKER_HOST
            or target_host.endswith("." + self.ATTACKER_HOST)
        )

    def _build_url(
        self, url: str, parameter: str, value: str
    ) -> str:
        parsed = urlparse(url)
        params = dict(
            parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        )
        params[parameter] = value
        query = urlencode(params, doseq=True)
        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            query,
            parsed.fragment
        ))

    async def execute(
        self,
        url: str,
        parameter: str = None
    ):
        if not self.scope.is_allowed(url):
            return {
                "success": False,
                "error": "URL outside scope"
            }

        parsed = urlparse(url)
        params = dict(
            parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        )

        # Auto-detect redirect parameters if none specified
        test_params = []
        if parameter:
            test_params = [parameter]
        else:
            for p in params:
                if p.lower() in self.REDIRECT_PARAMS:
                    test_params.append(p)
            if not test_params:
                return {
                    "success": True,
                    "candidate": False,
                    "validated": False,
                    "category": "open_redirect",
                    "url": url,
                    "reason": "No redirect-like parameters found"
                }

        redirect_detected = False
        results = []

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        try:
            async with make_client(self.scope, 
                timeout=8,
                follow_redirects=False,
                headers=req_headers
            ) as client:

                for param in test_params:
                    for payload in self.REDIRECT_PAYLOADS:
                        test_url = self._build_url(
                            url, param, payload
                        )

                        if not self.scope.is_allowed(test_url):
                            continue

                        try:
                            response = await client.get(
                                test_url
                            )

                            location = response.headers.get(
                                "location", ""
                            )

                            is_redirect = (
                                response.status_code
                                in (301, 302, 303, 307, 308)
                            )

                            redirects_external = (
                                is_redirect
                                and self._redirects_to_attacker(
                                    test_url, location
                                )
                            )

                            results.append({
                                "parameter": param,
                                "payload": payload,
                                "status_code": (
                                    response.status_code
                                ),
                                "location": (
                                    location[:100]
                                    if location else None
                                ),
                                "is_redirect": is_redirect,
                                "redirects_external": (
                                    redirects_external
                                )
                            })

                            if redirects_external:
                                redirect_detected = True

                        except Exception as exc:
                            results.append({
                                "parameter": param,
                                "payload": payload,
                                "error": str(exc)
                            })

        except Exception as exc:
            return {
                "success": False,
                "error": str(exc)
            }

        return {
            "success": True,
            "candidate": redirect_detected,
            "validated": redirect_detected,
            "category": "open_redirect",
            "url": url,
            "tests": results,
            "reason": (
                "Open redirect detected"
                if redirect_detected
                else "No open redirect detected"
            )
        }
