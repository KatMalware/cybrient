from urllib.parse import urlparse

from core.safe_http import make_client

from recon.baseline import ensure as ensure_baseline


class AuthTool:
    """Analyze authentication endpoints for security weaknesses:
    rate limiting, default credentials, account enumeration,
    and weak password policy."""

    name = "auth"

    # Default credentials to test
    DEFAULT_CREDS = [
        {"email": "admin@juice-sh.op", "password": "admin123"},
        {"email": "admin", "password": "admin"},
        {"email": "admin", "password": "password"},
        {"email": "admin", "password": "admin123"},
        {"email": "test@test.com", "password": "test"},
        {"email": "user@user.com", "password": "user"},
    ]

    LOGIN_ENDPOINTS = [
        "/rest/user/login",
        "/api/login",
        "/auth/login",
        "/login",
        "/api/auth/login",
    ]

    REGISTER_ENDPOINTS = [
        "/api/Users/",
        "/api/register",
        "/register",
    ]

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url: str, mode: str = "analyze"):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        findings = []

        # Extract base URL
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        req_headers = {"Content-Type": "application/json"}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        try:
            async with make_client(self.scope, 
                timeout=8,
                follow_redirects=True,
                headers=req_headers
            ) as client:

                # Catch-all / soft-404 baseline: a SPA (e.g. Next.js on Vercel)
                # serves its index.html with HTTP 200 for EVERY path, including
                # /login and /register that don't really exist as APIs. Without
                # this guard the tool reads that shell as "endpoint exists" and
                # "registration succeeded" → false positives. Fail-safe: an
                # inactive baseline (offline / no catch-all) suppresses nothing.
                catchall = await ensure_baseline(self.scope, base_url, req_headers)

                # Test 1: Rate limiting check — test against actual
                # login endpoints, NOT the homepage. Sending GETs to
                # the root URL always passes (no site 429s its index).
                for endpoint in self.LOGIN_ENDPOINTS:
                    login_url = base_url.rstrip("/") + endpoint
                    if not self.scope.is_allowed(login_url):
                        continue
                    # Only test endpoints that actually exist as an auth API.
                    try:
                        probe = await client.post(
                            login_url,
                            json={"email": "probe@test.com", "password": "probe"},
                        )
                        if probe.status_code in (404, 405, 403):
                            continue  # endpoint doesn't exist or blocked
                        ctype = probe.headers.get("content-type", "")
                        # A catch-all SPA shell is not a real login API — rate-
                        # limit-testing a static page is meaningless.
                        if catchall.matches(probe.status_code, probe.text, ctype):
                            continue
                        if "html" in ctype.lower():
                            continue  # served the app HTML, not an auth endpoint
                    except Exception:
                        continue

                    resps = []
                    for _ in range(5):
                        try:
                            resps.append(await client.post(
                                login_url,
                                json={"email": "ratelimit@test.com", "password": "wrong"},
                            ))
                        except Exception:
                            pass

                    if resps and not any(
                        r.status_code == 429 for r in resps
                    ):
                        findings.append({
                            "type": "missing_rate_limiting",
                            "detail": (
                                "No rate limiting on "
                                "authentication endpoint"
                            ),
                            "endpoint": endpoint,
                        })
                        break  # one endpoint is enough

                # Test 2: Default credentials
                await self._test_default_credentials(
                    client, base_url, findings, catchall
                )

                # Test 3: Account enumeration
                await self._test_account_enumeration(
                    client, base_url, findings, catchall
                )

                # Test 4: Weak password policy
                await self._test_weak_password_policy(
                    client, base_url, findings, catchall
                )

        except Exception as exc:
            return {"success": False, "error": str(exc)}

        # Only mark as validated if we found strong evidence
        # (default creds, account enumeration, weak password).
        # Missing rate limiting alone is a candidate, not confirmed.
        strong_findings = [
            f for f in findings
            if f["type"] in ("default_credentials", "account_enumeration", "weak_password_policy")
        ]
        is_candidate = len(findings) > 0
        is_validated = len(strong_findings) > 0

        # Report against the host (not the specific probed path): the auth
        # tool always tests the same hardcoded login/register endpoints
        # regardless of which URL the planner invoked it on, so anchoring the
        # finding to base_url collapses the otherwise-duplicate findings (one
        # per admin path the planner guessed) into a single auth finding.
        return {
            "success": True,
            "candidate": is_candidate,
            "validated": is_validated,
            "category": "auth",
            "url": base_url,
            "findings": findings,
            "reason": (
                f"Auth issues: "
                f"{', '.join(f['type'] for f in findings)}"
                if is_candidate
                else "No auth issues detected"
            ),
        }

    # =========================================================
    # Test Methods
    # =========================================================

    async def _test_default_credentials(
        self, client, base_url, findings, catchall
    ):
        """Test common default credentials against login endpoints."""
        for endpoint in self.LOGIN_ENDPOINTS:
            login_url = base_url.rstrip("/") + endpoint
            if not self.scope.is_allowed(login_url):
                continue
            for creds in self.DEFAULT_CREDS:
                try:
                    res = await client.post(
                        login_url,
                        json=creds,
                        headers={
                            "Content-Type": "application/json"
                        },
                    )
                    ctype = res.headers.get("content-type", "")
                    # A real auth success is a JSON token response — a catch-all
                    # SPA shell (200 + index.html) is not a login success.
                    if catchall.matches(res.status_code, res.text, ctype):
                        continue
                    if res.status_code == 200 and "json" in ctype.lower():
                        body = res.text.lower()
                        if any(
                            k in body
                            for k in [
                                "token",
                                "authentication",
                                "access_token",
                            ]
                        ):
                            findings.append({
                                "type": "default_credentials",
                                "detail": (
                                    f"Login succeeded with "
                                    f"{creds['email']}:"
                                    f"{creds['password']}"
                                ),
                                "endpoint": endpoint,
                                "evidence": res.text[:200],
                            })
                            return  # One is enough
                except Exception:
                    continue

    async def _test_account_enumeration(
        self, client, base_url, findings, catchall
    ):
        """Test if valid vs invalid usernames return different error messages."""
        for endpoint in self.LOGIN_ENDPOINTS:
            login_url = base_url.rstrip("/") + endpoint
            if not self.scope.is_allowed(login_url):
                continue
            try:
                # Known likely-valid email
                res_valid = await client.post(
                    login_url,
                    json={
                        "email": "admin@juice-sh.op",
                        "password": "wrongpassword_xyz",
                    },
                    headers={
                        "Content-Type": "application/json"
                    },
                )
                # Definitely invalid email
                res_invalid = await client.post(
                    login_url,
                    json={
                        "email": "nonexistent_x9z@doesnotexist.fake",
                        "password": "wrongpassword_xyz",
                    },
                    headers={
                        "Content-Type": "application/json"
                    },
                )
                # A catch-all SPA returns the same index.html for both — not a
                # real login API, so any body diff is noise, not enumeration.
                if catchall.matches(res_valid.status_code, res_valid.text,
                                    res_valid.headers.get("content-type", "")):
                    continue
                # If both return same status but different bodies
                if (
                    res_valid.status_code
                    == res_invalid.status_code
                ):
                    if res_valid.text != res_invalid.text:
                        findings.append({
                            "type": "account_enumeration",
                            "detail": (
                                "Different error messages "
                                "for valid vs invalid "
                                "usernames enable account "
                                "enumeration"
                            ),
                            "endpoint": endpoint,
                            "evidence": (
                                f"Valid: {res_valid.text[:80]}"
                                f" | Invalid: "
                                f"{res_invalid.text[:80]}"
                            ),
                        })
                        return
            except Exception:
                continue

    async def _test_weak_password_policy(
        self, client, base_url, findings, catchall
    ):
        """Test if registration accepts very weak passwords.

        Only flags when the registration *actually succeeded*: a JSON response
        with a positive success signal (201 Created, or a token/user/id in the
        body). A bare HTTP 200 is NOT enough — a catch-all SPA (Next.js/Vercel)
        serves its index.html with 200 for /register even though no account was
        created, which previously produced a false "accepted 1-char password".
        """
        for endpoint in self.REGISTER_ENDPOINTS:
            reg_url = base_url.rstrip("/") + endpoint
            if not self.scope.is_allowed(reg_url):
                continue
            try:
                payload = {
                    "email": (
                        f"weakpwd_probe_{id(self)}"
                        f"@cybrient.test"
                    ),
                    "password": "1",
                    "passwordRepeat": "1",
                }
                res = await client.post(
                    reg_url,
                    json=payload,
                    headers={
                        "Content-Type": "application/json"
                    },
                )
                if res.status_code not in (200, 201):
                    continue
                ctype = res.headers.get("content-type", "")
                # Catch-all SPA shell or non-JSON page → not a real registration.
                if catchall.matches(res.status_code, res.text, ctype):
                    continue
                if "json" not in ctype.lower():
                    continue
                body_l = res.text.lower()
                created = res.status_code == 201 or any(
                    k in body_l for k in
                    ("token", "authentication", '"id"', "success", "created", "user")
                )
                if not created:
                    continue  # 200 + JSON but no success signal — likely rejected
                findings.append({
                    "type": "weak_password_policy",
                    "detail": (
                        "Registration accepted a "
                        "1-character password"
                    ),
                    "endpoint": endpoint,
                    "evidence": res.text[:200],
                })
                return
            except Exception:
                continue
