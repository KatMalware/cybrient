from urllib.parse import urlparse

from core.safe_http import make_client


class HeaderSecurityTool:
    """Analyze HTTP response security headers,
    cookies, CORS, and server disclosure."""

    name = "headers"

    def __init__(self, scope):
        self.scope = scope

    # =========================================================
    # SECURITY HEADER CHECKS
    # =========================================================

    REQUIRED_HEADERS = [
        {
            "header": "Content-Security-Policy",
            "severity": "high",
            "recommendation": (
                "Add a Content-Security-Policy "
                "header to prevent XSS and "
                "data injection attacks."
            )
        },
        {
            "header": "X-Frame-Options",
            "severity": "medium",
            "recommendation": (
                "Add X-Frame-Options: DENY "
                "or SAMEORIGIN to prevent "
                "clickjacking."
            )
        },
        {
            "header": "X-Content-Type-Options",
            "severity": "low",
            "recommendation": (
                "Add X-Content-Type-Options: "
                "nosniff to prevent MIME "
                "type sniffing."
            )
        },
        {
            "header": "Strict-Transport-Security",
            "severity": "high",
            "recommendation": (
                "Add HSTS header with "
                "max-age=31536000 and "
                "includeSubDomains."
            )
        },
        {
            "header": "Referrer-Policy",
            "severity": "low",
            "recommendation": (
                "Add Referrer-Policy: "
                "strict-origin-when-cross-origin"
            )
        },
        {
            "header": "Permissions-Policy",
            "severity": "low",
            "recommendation": (
                "Add Permissions-Policy to "
                "restrict browser features."
            )
        },
        {
            "header": "X-XSS-Protection",
            "severity": "info",
            "recommendation": (
                "Deprecated but consider "
                "X-XSS-Protection: 0 "
                "(rely on CSP instead)."
            )
        },
    ]

    # =========================================================
    # EXECUTE
    # =========================================================

    async def execute(self, url: str):

        if not self.scope.is_allowed(url):
            return {
                "success": False,
                "error": "URL outside scope"
            }

        parsed = urlparse(url)
        is_https = parsed.scheme == "https"

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        try:
            async with make_client(self.scope, 
                timeout=10,
                follow_redirects=True,
                headers=req_headers
            ) as client:

                response = await client.get(url)

        except Exception as exc:
            return {
                "success": False,
                "error": str(exc)
            }

        headers = dict(response.headers)

        # -------------------------------------------------
        # CATCH-ALL / SOFT-404 SUPPRESSION
        # -------------------------------------------------
        # A SPA serves the same index.html (HTTP 200) for every path, so without
        # this guard we'd raise one "missing headers" finding per nonexistent
        # endpoint. Audit the canonical root; skip catch-all duplicates.
        catchall = getattr(self.scope, "catchall", None)
        req_path = parsed.path or "/"
        if (catchall is not None and req_path not in ("", "/")
                and catchall.matches(response.status_code, response.text,
                                     response.headers.get("content-type", ""))):
            return {
                "success": True,
                "candidate": False,
                "validated": False,
                "category": "headers",
                "url": url,
                "missing_headers": [],
                "catchall": True,
                "reason": (
                    "Response is the site's catch-all/soft-404 page; header "
                    "audit deferred to the canonical URL."
                ),
            }

        # -------------------------------------------------
        # SECURITY HEADER ANALYSIS
        # -------------------------------------------------

        header_results = []
        missing_headers = []

        for check in self.REQUIRED_HEADERS:

            header_name = check["header"]
            severity = check["severity"]

            # Skip HSTS for HTTP-only
            if (
                header_name ==
                "Strict-Transport-Security"
                and not is_https
            ):
                severity = "info"

            # Case-insensitive lookup
            value = None
            for k, v in headers.items():
                if k.lower() == header_name.lower():
                    value = v
                    break

            status = (
                "present" if value
                else "missing"
            )

            result = {
                "header": header_name,
                "status": status,
                "value": value,
                "severity": severity,
                "recommendation": (
                    check["recommendation"]
                )
            }

            header_results.append(result)

            if status == "missing":
                missing_headers.append(result)

        # -------------------------------------------------
        # COOKIE ANALYSIS
        # -------------------------------------------------

        cookie_results = []

        set_cookies = response.headers.get_list(
            "set-cookie"
        )

        for cookie_str in set_cookies:

            parts = cookie_str.split(";")
            name_value = parts[0].strip()
            name = name_value.split("=")[0]
            flags = cookie_str.lower()

            cookie_result = {
                "name": name,
                "httponly": "httponly" in flags,
                "secure": "secure" in flags,
                "samesite": None
            }

            for part in parts:
                part_lower = part.strip().lower()
                if part_lower.startswith("samesite"):
                    cookie_result["samesite"] = (
                        part.strip()
                        .split("=")[1]
                        .strip()
                        if "=" in part else "Lax"
                    )

            issues = []

            if not cookie_result["httponly"]:
                issues.append("Missing HttpOnly")
            if not cookie_result["secure"]:
                issues.append("Missing Secure")
            if not cookie_result["samesite"]:
                issues.append("Missing SameSite")

            cookie_result["issues"] = issues
            cookie_results.append(cookie_result)

        # -------------------------------------------------
        # CORS ANALYSIS
        # -------------------------------------------------

        cors_result = {}

        try:
            async with make_client(self.scope, 
                timeout=10,
                follow_redirects=True,
                headers=req_headers
            ) as client:

                cors_headers = dict(req_headers)
                cors_headers["Origin"] = "https://evil.com"
                cors_response = await client.get(
                    url,
                    headers=cors_headers
                )

                acao = cors_response.headers.get(
                    "access-control-allow-origin"
                )

                cors_result = {
                    "allow_origin": acao,
                    "wildcard": acao == "*",
                    "reflects_origin": (
                        acao == "https://evil.com"
                    ),
                    "misconfigured": (
                        acao == "*"
                        or acao == "https://evil.com"
                    )
                }

        except Exception:
            cors_result = {
                "error": "Could not check CORS"
            }

        # -------------------------------------------------
        # SERVER DISCLOSURE
        # -------------------------------------------------

        server_info = {}

        server_header = headers.get("server")
        if server_header:
            server_info["server"] = server_header

        powered_by = headers.get(
            "x-powered-by"
        )
        if powered_by:
            server_info["x-powered-by"] = powered_by

        # -------------------------------------------------
        # RESULT
        # -------------------------------------------------

        return {
            "success": True,
            "url": url,
            "status_code": response.status_code,
            "is_https": is_https,
            "header_checks": header_results,
            "missing_headers": missing_headers,
            "cookies": cookie_results,
            "cors": cors_result,
            "server_disclosure": server_info,
            "total_missing": len(missing_headers),
        }
