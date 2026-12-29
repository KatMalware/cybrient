"""JWT Security Analysis Tool.

Analyzes JSON Web Tokens for security weaknesses:
- Algorithm confusion (none, HS256 vs RS256)
- Weak secret detection via common password list
- Claims analysis (missing exp, sensitive data exposure)
- Header injection vectors (kid, jku, jwk)
"""

import base64
import hashlib
import hmac
import json
import time

from core.safe_http import make_client


class JWTAnalyzerTool:
    """Analyze JWT tokens for cryptographic and configuration weaknesses."""

    name = "jwt_analyzer"

    # Common weak secrets to test HMAC-signed tokens against
    WEAK_SECRETS = [
        "secret",
        "password",
        "123456",
        "admin",
        "key",
        "jwt_secret",
        "changeme",
        "test",
        "default",
        "supersecret",
        "mysecret",
        "jwt",
        "token",
        "s3cret",
        "keyboard cat",
        "shhh",
        "passw0rd",
        # Juice Shop specific
        "1",
        "a]V@]SX",
    ]

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url: str, token: str = None):
        """Analyze a JWT token for security weaknesses.

        Args:
            url: Target application URL
            token: JWT token string. If None, attempts to extract
                   from the scope's authentication cookie/header.

        Returns:
            dict with success, candidate, validated, category, findings, reason
        """
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        # Try to obtain a token
        if not token:
            token = self._extract_token_from_scope()

        if not token:
            # Try to obtain one from the target
            token = await self._obtain_token(url)

        if not token:
            return {
                "success": True,
                "candidate": False,
                "validated": False,
                "category": "jwt",
                "url": url,
                "reason": "No JWT token found to analyze",
            }

        findings = []

        # Decode the token
        decoded = self._decode_jwt(token)
        if not decoded:
            return {
                "success": True,
                "candidate": False,
                "validated": False,
                "category": "jwt",
                "url": url,
                "reason": "Failed to decode JWT token",
            }

        header, payload, signature = decoded

        # ------------------------------------------
        # Check 1: Algorithm analysis
        # ------------------------------------------
        self._check_algorithm(header, findings)

        # ------------------------------------------
        # Check 2: Weak secret detection (HMAC only)
        # ------------------------------------------
        alg = header.get("alg", "").upper()
        if alg.startswith("HS"):
            self._check_weak_secret(token, alg, findings)

        # ------------------------------------------
        # Check 3: Claims analysis
        # ------------------------------------------
        self._check_claims(payload, findings)

        # ------------------------------------------
        # Check 4: Header injection vectors
        # ------------------------------------------
        self._check_header_injection(header, findings)

        # ------------------------------------------
        # Check 5: Sensitive data in payload
        # ------------------------------------------
        self._check_sensitive_data(payload, findings)

        candidate = len(findings) > 0

        return {
            "success": True,
            "candidate": candidate,
            "validated": candidate,
            "category": "jwt",
            "url": url,
            "token_header": header,
            "token_payload": {
                k: v for k, v in payload.items()
                if k not in ("password", "secret")
            },
            "findings": findings,
            "reason": (
                f"JWT security issues: "
                f"{', '.join(f['type'] for f in findings)}"
                if candidate
                else "No JWT security issues detected"
            ),
        }

    # =========================================================
    # Token Extraction
    # =========================================================

    def _extract_token_from_scope(self):
        """Try to extract JWT from scope's auth cookie/header."""
        cookie = getattr(self.scope, "cookie", None)
        if not cookie:
            return None

        # Check if the cookie value itself is a JWT (Bearer token)
        if cookie.startswith("Bearer "):
            token = cookie[7:].strip()
            if self._is_jwt(token):
                return token

        # Check cookie string for token= or jwt= fields
        for part in cookie.split(";"):
            part = part.strip()
            if "=" in part:
                name, _, value = part.partition("=")
                value = value.strip()
                if self._is_jwt(value):
                    return value

        # Check if the whole cookie is a JWT
        if self._is_jwt(cookie):
            return cookie

        return None

    async def _obtain_token(self, url):
        """Attempt to obtain a JWT from the target's login endpoint."""
        req_headers = {"Content-Type": "application/json"}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        try:
            async with make_client(self.scope, 
                timeout=8,
                follow_redirects=True,
                headers=req_headers,
            ) as client:
                # Try common login endpoints
                login_urls = [
                    f"{url}/rest/user/login",
                    f"{url}/api/login",
                    f"{url}/auth/login",
                ]
                for login_url in login_urls:
                    if not self.scope.is_allowed(login_url):
                        continue
                    try:
                        res = await client.post(
                            login_url,
                            json={"email": "admin@juice-sh.op", "password": "admin123"},
                        )
                        if res.status_code == 200:
                            body = res.json()
                            token = (
                                body.get("authentication", {}).get("token")
                                or body.get("token")
                                or body.get("access_token")
                            )
                            if token and self._is_jwt(token):
                                return token
                    except Exception:
                        continue

                # Check if current auth header contains a JWT
                for login_url in login_urls[:1]:
                    try:
                        res = await client.get(url)
                        auth_header = res.headers.get("authorization", "")
                        if auth_header.startswith("Bearer "):
                            token = auth_header[7:]
                            if self._is_jwt(token):
                                return token
                    except Exception:
                        pass

        except Exception:
            pass

        return None

    # =========================================================
    # JWT Decoding
    # =========================================================

    @staticmethod
    def _is_jwt(token):
        """Check if a string looks like a JWT (three base64 parts)."""
        parts = token.split(".")
        if len(parts) != 3:
            return False
        try:
            # Try decoding the first two parts
            for part in parts[:2]:
                padded = part + "=" * (4 - len(part) % 4)
                base64.urlsafe_b64decode(padded)
            return True
        except Exception:
            return False

    @staticmethod
    def _b64_decode(data):
        """Base64url decode with padding."""
        padded = data + "=" * (4 - len(data) % 4)
        return base64.urlsafe_b64decode(padded)

    def _decode_jwt(self, token):
        """Decode a JWT token without verification.

        Returns:
            tuple of (header_dict, payload_dict, signature_bytes) or None
        """
        parts = token.split(".")
        if len(parts) != 3:
            return None

        try:
            header = json.loads(self._b64_decode(parts[0]))
            payload = json.loads(self._b64_decode(parts[1]))
            signature = self._b64_decode(parts[2])
            return header, payload, signature
        except Exception:
            return None

    # =========================================================
    # Security Checks
    # =========================================================

    def _check_algorithm(self, header, findings):
        """Check for algorithm-related vulnerabilities."""
        alg = header.get("alg", "")

        # 'none' algorithm — signature bypass
        if alg.lower() == "none":
            findings.append({
                "type": "alg_none",
                "severity": "CRITICAL",
                "detail": "JWT uses 'none' algorithm — signature verification bypassed",
            })

        # HS256 — symmetric, susceptible to brute force
        elif alg == "HS256":
            findings.append({
                "type": "weak_algorithm",
                "severity": "MEDIUM",
                "detail": "JWT uses HS256 (symmetric) — vulnerable to secret brute-forcing",
            })

        # No algorithm specified
        elif not alg:
            findings.append({
                "type": "missing_algorithm",
                "severity": "HIGH",
                "detail": "JWT header missing 'alg' field",
            })

    def _check_weak_secret(self, token, alg, findings):
        """Test HMAC-signed tokens against common weak secrets."""
        parts = token.split(".")
        signing_input = f"{parts[0]}.{parts[1]}".encode("utf-8")
        actual_sig = self._b64_decode(parts[2])

        hash_func = {
            "HS256": hashlib.sha256,
            "HS384": hashlib.sha384,
            "HS512": hashlib.sha512,
        }.get(alg, hashlib.sha256)

        for secret in self.WEAK_SECRETS:
            computed = hmac.new(
                secret.encode("utf-8"),
                signing_input,
                hash_func,
            ).digest()

            if hmac.compare_digest(computed, actual_sig):
                findings.append({
                    "type": "weak_secret",
                    "severity": "CRITICAL",
                    "detail": f"JWT signed with weak secret: '{secret}'",
                    "secret": secret,
                })
                break  # Found the secret, no need to continue

    def _check_claims(self, payload, findings):
        """Analyze JWT claims for security issues."""
        # Missing expiration
        if "exp" not in payload:
            findings.append({
                "type": "missing_expiry",
                "severity": "MEDIUM",
                "detail": "JWT has no expiration claim (exp) — token never expires",
            })
        else:
            exp = payload["exp"]
            now = time.time()
            remaining = exp - now
            # Token valid for more than 30 days
            if remaining > 30 * 24 * 3600:
                findings.append({
                    "type": "long_expiry",
                    "severity": "LOW",
                    "detail": f"JWT expiry is very long ({int(remaining / 86400)} days)",
                })

        # Missing issued-at
        if "iat" not in payload:
            findings.append({
                "type": "missing_iat",
                "severity": "LOW",
                "detail": "JWT missing 'iat' (issued at) claim",
            })

    def _check_header_injection(self, header, findings):
        """Check for header parameters that could allow key injection."""
        dangerous_params = {
            "kid": "Key ID — could allow SQL injection or path traversal",
            "jku": "JWK Set URL — could allow key substitution via attacker-controlled URL",
            "jwk": "Embedded JWK — could allow attacker to supply their own key",
            "x5u": "X.509 URL — could allow certificate substitution",
            "x5c": "X.509 chain — could allow embedding attacker certificate",
        }

        for param, description in dangerous_params.items():
            if param in header:
                findings.append({
                    "type": f"header_{param}",
                    "severity": "HIGH",
                    "detail": f"JWT header contains '{param}': {description}",
                    "value": str(header[param])[:100],
                })

    def _check_sensitive_data(self, payload, findings):
        """Check for sensitive data exposed in the JWT payload."""
        sensitive_keys = {
            "password": "Password stored in JWT payload",
            "passwd": "Password stored in JWT payload",
            "secret": "Secret value in JWT payload",
            "credit_card": "Credit card data in JWT payload",
            "ssn": "SSN in JWT payload",
            "social_security": "Social security number in JWT payload",
            "private_key": "Private key in JWT payload",
        }

        for key, description in sensitive_keys.items():
            if key in payload:
                findings.append({
                    "type": "sensitive_data",
                    "severity": "HIGH",
                    "detail": description,
                    "key": key,
                })

        # Check for PII that probably shouldn't be in a client-accessible token
        pii_keys = {"phone", "address", "dob", "date_of_birth"}
        for key in pii_keys:
            if key in payload:
                findings.append({
                    "type": "pii_in_token",
                    "severity": "LOW",
                    "detail": f"PII field '{key}' found in JWT payload",
                    "key": key,
                })
