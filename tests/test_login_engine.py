"""Regression: active login engine (auth/login.py).

Performs a real login flow against an in-process ``httpx.MockTransport`` (no
network): credentials -> captured session (bearer token or Set-Cookie) ->
verification -> a live AuthProfile the whole fleet honours. Also checks the
RFC-6238 TOTP second factor, the fail-safe (a broken login downgrades to
unauthenticated, never invents a session), and that a captured session is
materialised back into the CYBRIENT_* env schema so the 2-identity BOLA
executor authenticates. Secrets must never appear in any summary.

Run: PYTHONPATH=. python tests/test_login_engine.py
"""
import asyncio
import json
import os
import sys

import httpx

from auth.login import (LoginConfig, LoginOutcome, compute_totp, perform_login,
                        login_config_from_env, establish_all_sessions,
                        _dig, _auto_token)
from auth.profiles import load_profiles_from_env

# RFC-6238 Appendix B shared secret ("12345678901234567890" in base32).
TOTP_SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
SECRET = "hunter2-super-secret-passw0rd"              # must never be logged
TOKEN = "eyJhbGciOiJIUzI1NiJ9.PAYLOAD.SIGNATURE-do-not-log"  # must never be logged


def _make_transport():
    """A stand-in login server: /login (creds [+otp]), /me (verify), /login-cookie."""
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/api/auth/login"):
            body = json.loads(request.content.decode() or "{}")
            good = body.get("email") == "user@test" and body.get("password") == SECRET
            if good and ("otp" not in body or body.get("otp") == compute_totp(TOTP_SEED)):
                return httpx.Response(200, json={"authentication": {"token": TOKEN}})
            return httpx.Response(401, json={"error": "invalid credentials"})
        if url.endswith("/api/auth/me"):
            if request.headers.get("authorization") == f"Bearer {TOKEN}":
                return httpx.Response(200, json={"email": "user@test", "role": "admin"})
            return httpx.Response(401, json={})
        if url.endswith("/login-cookie"):
            return httpx.Response(200, headers={"set-cookie": "SESSION=abc123xyz; Path=/"},
                                  json={"ok": True})
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def test_totp_rfc6238():
    # RFC-6238 Appendix B vectors (SHA-1, 6 digits = last 6 of the 8-digit TOTP).
    assert compute_totp(TOTP_SEED, at=59) == "287082", compute_totp(TOTP_SEED, at=59)
    assert compute_totp(TOTP_SEED, at=1111111109) == "081804"
    assert compute_totp(TOTP_SEED, at=2000000000) == "279037"
    print("  [PASS] TOTP matches RFC-6238 Appendix B vectors")


def test_dig_and_auto_token():
    assert _dig({"a": {"b": "x"}}, "a.b") == "x"
    assert _dig({"a": [{"t": "z"}]}, "a.0.t") == "z"
    assert _dig({"a": {}}, "a.missing") is None
    assert _auto_token({"data": {"accessToken": "abcd1234efgh"}}) == "abcd1234efgh"
    assert _auto_token({"nope": "x"}) is None
    print("  [PASS] dot-path dig + nested token auto-detect")


def test_bearer_capture_and_verify():
    cfg = LoginConfig(name="primary", login_url="https://t/api/auth/login",
                      user_field="email", username="user@test", password=SECRET,
                      token_path="authentication.token",
                      verify_url="https://t/api/auth/me", verify_expect="admin")
    out = asyncio.run(perform_login(cfg, transport=_make_transport()))
    assert out.ok, out.summary
    assert out.profile.kind == "bearer"
    assert out.profile.header_name == "Authorization"
    assert out.profile.value == f"Bearer {TOKEN}"
    assert "verified" in out.summary
    # redaction: neither the token nor the password may leak into the summary.
    assert TOKEN not in out.summary and SECRET not in out.summary, out.summary
    print("  [PASS] bearer token captured, verified against /me, and redacted")


def test_auto_token_without_path():
    cfg = LoginConfig(name="primary", login_url="https://t/api/auth/login",
                      username="user@test", password=SECRET)  # no token_path → auto
    out = asyncio.run(perform_login(cfg, transport=_make_transport()))
    assert out.ok and out.profile.value == f"Bearer {TOKEN}", out.summary
    print("  [PASS] token auto-detected when no token_path is given")


def test_totp_single_step():
    cfg = LoginConfig(name="primary", login_url="https://t/api/auth/login",
                      username="user@test", password=SECRET, token_path="authentication.token",
                      otp_field="otp", otp_provider="totp", otp_secret=TOTP_SEED)
    out = asyncio.run(perform_login(cfg, transport=_make_transport()))
    assert out.ok, out.summary
    assert out.profile.value == f"Bearer {TOKEN}"
    print("  [PASS] TOTP 2FA submitted in the login body (single-step)")


def test_cookie_capture():
    cfg = LoginConfig(name="primary", login_url="https://t/login-cookie",
                      username="user@test", password=SECRET)  # response has no token key
    out = asyncio.run(perform_login(cfg, transport=_make_transport()))
    assert out.ok, out.summary
    assert out.profile.kind == "cookie" and out.profile.header_name == "Cookie"
    assert "SESSION=abc123xyz" in out.profile.value
    print("  [PASS] Set-Cookie session captured when no token is returned")


def test_failsafe_bad_creds():
    cfg = LoginConfig(name="primary", login_url="https://t/api/auth/login",
                      username="user@test", password="WRONG", token_path="authentication.token")
    out = asyncio.run(perform_login(cfg, transport=_make_transport()))
    assert out.ok is False
    assert out.profile.authenticated is False  # never invents a session
    assert "WRONG" not in out.summary
    print("  [PASS] bad credentials → unauthenticated (fail-safe), nothing invented")


def test_failsafe_verify_mismatch():
    # Captures a token but verification endpoint rejects it → downgrade.
    cfg = LoginConfig(name="primary", login_url="https://t/api/auth/login",
                      username="user@test", password=SECRET, token_path="authentication.token",
                      verify_url="https://t/api/auth/me", verify_expect="SUPERADMIN")
    out = asyncio.run(perform_login(cfg, transport=_make_transport()))
    assert out.ok is False and out.profile.authenticated is False, out.summary
    print("  [PASS] token captured but verify mismatch → downgraded to unauthenticated")


def test_not_configured():
    out = asyncio.run(perform_login(LoginConfig(name="primary")))  # no url/user
    assert out.ok is False and "not configured" in out.summary
    print("  [PASS] missing config → no-op unauthenticated outcome (no network)")


def test_establish_materialises_identity_into_env():
    """A KIND=login identity, once logged in, must look exactly like a static
    bearer identity to load_profiles_from_env() — this is what unlocks
    authenticated 2-identity BOLA with no extra wiring."""
    keys = ["CYBRIENT_ID1_KIND", "CYBRIENT_ID1_LOGIN_URL", "CYBRIENT_ID1_USER",
            "CYBRIENT_ID1_PASS", "CYBRIENT_ID1_TOKEN_PATH", "CYBRIENT_ID1_TOKEN"]
    saved = {k: os.environ.get(k) for k in keys}
    try:
        os.environ["CYBRIENT_ID1_KIND"] = "login"
        os.environ["CYBRIENT_ID1_LOGIN_URL"] = "https://t/api/auth/login"
        os.environ["CYBRIENT_ID1_USER"] = "user@test"
        os.environ["CYBRIENT_ID1_PASS"] = SECRET
        os.environ["CYBRIENT_ID1_TOKEN_PATH"] = "authentication.token"
        os.environ.pop("CYBRIENT_ID1_TOKEN", None)

        outs = asyncio.run(establish_all_sessions(transport=_make_transport()))
        assert any(o.ok for o in outs), [o.summary for o in outs]
        # Materialised into the static schema:
        assert os.environ["CYBRIENT_ID1_KIND"] == "bearer"
        assert os.environ["CYBRIENT_ID1_TOKEN"] == TOKEN
        # And now read back as an authenticated identity by the normal loader:
        _primary, identities = load_profiles_from_env()
        assert any(p.authenticated and p.value == f"Bearer {TOKEN}" for p in identities)
        print("  [PASS] logged-in identity materialised into env → authenticated BOLA ready")
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


if __name__ == "__main__":
    tests = [
        test_totp_rfc6238, test_dig_and_auto_token, test_bearer_capture_and_verify,
        test_auto_token_without_path, test_totp_single_step, test_cookie_capture,
        test_failsafe_bad_creds, test_failsafe_verify_mismatch, test_not_configured,
        test_establish_materialises_identity_into_env,
    ]
    try:
        for t in tests:
            t()
        print("\n  ALL LOGIN-ENGINE TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
