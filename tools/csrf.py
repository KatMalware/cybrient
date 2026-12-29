import re
from urllib.parse import urlparse

from core.safe_http import make_client


class CSRFTool:
    """Check pages for Cross-Site Request Forgery protection.
    Supports both traditional HTML form-based apps and
    modern SPA/REST API applications."""

    name = "csrf"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url: str):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        vulnerable_forms = []
        api_csrf_issues = []
        cookie_issues = []

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        try:
            async with make_client(self.scope, 
                timeout=10, follow_redirects=True, headers=req_headers
            ) as client:
                res = await client.get(url)
                body = res.text

                # ── Phase 1: Traditional HTML form CSRF check ──
                forms = re.findall(
                    r"<form.*?>.*?</form>",
                    body,
                    re.DOTALL | re.IGNORECASE
                )
                for i, form in enumerate(forms):
                    method_match = re.search(
                        r'method=["\']?(post)["\']?',
                        form,
                        re.IGNORECASE
                    )
                    if not method_match:
                        continue

                    has_csrf_token = any(
                        token_name in form.lower()
                        for token_name in [
                            "csrf", "token", "_token",
                            "nonce", "authenticity_token",
                            "xsrf"
                        ]
                    )

                    if not has_csrf_token:
                        vulnerable_forms.append({
                            "form_index": i,
                            "has_token": False,
                            "method": "POST"
                        })

                # ── Phase 2: Cookie SameSite attribute check ──
                set_cookie_headers = res.headers.get_list(
                    "set-cookie"
                ) if hasattr(res.headers, 'get_list') else [
                    v for k, v in res.headers.multi_items()
                    if k.lower() == "set-cookie"
                ]

                # CSRF only applies to COOKIE-BASED session auth: the browser
                # auto-attaches the cookie on a cross-site request. An API that
                # authenticates via the Authorization header (Bearer/JWT) is
                # immune by design, so we must not flag it.
                cookie_based = bool(set_cookie_headers)

                for cookie_header in set_cookie_headers:
                    cookie_lower = cookie_header.lower()
                    cookie_name = cookie_header.split("=")[0].strip()
                    if "samesite" not in cookie_lower:
                        cookie_issues.append({
                            "cookie": cookie_name,
                            "issue": "Missing SameSite attribute",
                        })
                    elif "samesite=none" in cookie_lower:
                        cookie_issues.append({
                            "cookie": cookie_name,
                            "issue": "SameSite=None (CSRF vulnerable)",
                        })
                    if "httponly" not in cookie_lower:
                        cookie_issues.append({
                            "cookie": cookie_name,
                            "issue": "Missing HttpOnly flag",
                        })

                # ── Phase 3: SPA/REST API CSRF check ──
                # For SPAs, check if state-changing API endpoints
                # accept requests without any CSRF protection
                is_spa = (
                    not forms
                    or "angular" in body.lower()
                    or "react" in body.lower()
                    or "vue" in body.lower()
                    or "application/json" in res.headers.get(
                        "content-type", ""
                    )
                )

                # Only probe API CSRF on a COOKIE-BASED app. On a Bearer/JWT API
                # (no session cookie) CSRF does not apply, so probing it only
                # produces false positives (the old code even flagged 401s).
                if is_spa and cookie_based:
                    parsed = urlparse(url)
                    base = f"{parsed.scheme}://{parsed.netloc}"
                    api_endpoints = [
                        f"{base}/rest/user/login",
                        f"{base}/api/Users/",
                        f"{base}/api/Feedbacks/",
                        f"{base}/api/BasketItems/",
                        f"{base}/rest/basket/1",
                        f"{base}/profile",
                    ]

                    for ep in api_endpoints:
                        if not self.scope.is_allowed(ep):
                            continue
                        try:
                            ep_res = await client.post(
                                ep,
                                json={"test": "csrf_check"},
                                headers={
                                    "Content-Type": "application/json",
                                    "Origin": "http://evil.com",
                                }
                            )
                        except Exception:
                            continue
                        # Real, exploitable signal: a state-changing request is
                        # ACCEPTED (2xx) AND the server grants a CREDENTIALED
                        # cross-origin response (ACAO reflects us / * WITH
                        # allow-credentials: true) — that's CORS-based CSRF.
                        # A rejection (401/403) or a non-credentialed CORS is NOT
                        # a CSRF vulnerability.
                        if ep_res.status_code in (200, 201):
                            acao = ep_res.headers.get(
                                "access-control-allow-origin", "").lower()
                            acac = ep_res.headers.get(
                                "access-control-allow-credentials", "").lower()
                            if acac == "true" and ("evil.com" in acao or acao == "*"):
                                api_csrf_issues.append({
                                    "endpoint": ep,
                                    "status": ep_res.status_code,
                                    "issue": ("State-changing endpoint accepts a "
                                              "credentialed cross-origin request "
                                              "(CORS-based CSRF)"),
                                    "cors_origin": acao,
                                })

        except Exception as exc:
            return {"success": False, "error": str(exc)}

        is_vulnerable = (
            len(vulnerable_forms) > 0
            or len(api_csrf_issues) > 0
            or len(cookie_issues) > 0
        )

        reason_parts = []
        if vulnerable_forms:
            reason_parts.append(
                f"{len(vulnerable_forms)} forms lacking CSRF tokens"
            )
        if api_csrf_issues:
            reason_parts.append(
                f"{len(api_csrf_issues)} API endpoints without CSRF protection"
            )
        if cookie_issues:
            reason_parts.append(
                f"{len(cookie_issues)} cookie security issues"
            )

        evidence = (
            [{"type": "form_without_csrf_token", "detail": f} for f in vulnerable_forms]
            + [{"type": "cors_csrf", "detail": a} for a in api_csrf_issues]
            + [{"type": "insecure_cookie", "detail": c} for c in cookie_issues]
        )

        return {
            "success": True,
            "candidate": is_vulnerable,
            "validated": is_vulnerable,
            "category": "csrf",
            "url": url,
            "vulnerable_forms": vulnerable_forms,
            "api_csrf_issues": api_csrf_issues,
            "cookie_issues": cookie_issues,
            "evidence": evidence,
            "reason": (
                "CSRF issues: " + "; ".join(reason_parts)
                if is_vulnerable
                else "No CSRF vulnerabilities detected"
            )
        }
