"""Tests for auth profiles (cookie-free) and the two-identity BOLA executor.

    PYTHONPATH=. python tests/test_bola_auth.py
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scope.manager import ScopeManager
from auth.profiles import AuthProfile, load_profiles_from_env
from tools.bola import BolaTool
from tests.mocks.vuln_app import start_mock_server

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


# ------------------------------------------------------------- auth profiles
def test_auth_profiles_from_env():
    env = {
        "CYBRIENT_AUTH_KIND": "bearer", "CYBRIENT_AUTH_TOKEN": "abc123secret",
        "CYBRIENT_ID1_KIND": "bearer", "CYBRIENT_ID1_TOKEN": "tokenA",
        "CYBRIENT_ID2_KIND": "apikey", "CYBRIENT_ID2_HEADER": "X-API-Key",
        "CYBRIENT_ID2_VALUE": "keyB",
    }
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        primary, identities = load_profiles_from_env()
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    check(primary.kind == "bearer" and primary.headers() == {"Authorization": "Bearer abc123secret"},
          "bearer profile → Authorization: Bearer <token> (no Cookie)")
    check("Cookie" not in primary.headers(), "bearer auth sends NO Cookie header")
    check("abc123secret" not in primary.redacted(), "redacted() hides the secret")
    check(len(identities) == 2, "two identities loaded from env")
    check(identities[1].headers() == {"X-API-Key": "keyB"}, "apikey identity → custom header")

    # basic auth
    os.environ.update({"CYBRIENT_AUTH_KIND": "basic", "CYBRIENT_AUTH_USER": "u",
                       "CYBRIENT_AUTH_PASS": "p"})
    os.environ.pop("CYBRIENT_AUTH_TOKEN", None)
    try:
        p, _ = load_profiles_from_env()
        check(p.headers().get("Authorization", "").startswith("Basic "),
              "basic profile → Authorization: Basic <b64>")
    finally:
        for k in ("CYBRIENT_AUTH_KIND", "CYBRIENT_AUTH_USER", "CYBRIENT_AUTH_PASS"):
            os.environ.pop(k, None)


def test_apply_to_scope_is_cookie_free():
    sc = ScopeManager(["t"])
    AuthProfile("primary", "bearer", "Authorization", "Bearer xyz").apply_to_scope(sc)
    check(sc.auth_header_name == "Authorization" and sc.cookie == "Bearer xyz",
          "apply_to_scope wires bearer via Authorization header (not a cookie)")


# --------------------------------------------------------- two-identity BOLA
A = AuthProfile("identity1", "bearer", "Authorization", "Bearer tokenA")
B = AuthProfile("identity2", "bearer", "Authorization", "Bearer tokenB")


def test_bola():
    async def _run():
        base, httpd = start_mock_server()
        scope = ScopeManager(["127.0.0.1"])
        try:
            # Vulnerable: both identities read the same access-controlled object.
            vuln = await BolaTool(scope, identities=[A, B]).execute(
                url=f"{base}/account/secret")
            # Safe: object is A-owned, B is forbidden.
            safe = await BolaTool(scope, identities=[A, B]).execute(
                url=f"{base}/account/private")
            # Not testable with a single identity.
            one = await BolaTool(scope, identities=[A]).execute(
                url=f"{base}/account/secret")
        finally:
            httpd.shutdown()
        return vuln, safe, one

    vuln, safe, one = asyncio.run(_run())

    check(vuln["verification"] == "suspected" and vuln["candidate"] is True,
          "vulnerable object → SUSPECTED BOLA (cross-identity read, unauth denied)")
    check(vuln["validated"] is False,
          "BOLA capped at suspected (not auto-confirmed) — honest")
    check(bool(vuln["evidence"]["response_snippet"]),
          "BOLA finding carries A/B/unauth comparison evidence")

    check(safe["verification"] == "not_vulnerable" and safe["candidate"] is False,
          "A-owned object, B forbidden → not_vulnerable (no finding)")

    check(one["verification"] == "not_tested" and one["candidate"] is False,
          "single identity → not_tested (never claimed from status alone)")


if __name__ == "__main__":
    test_auth_profiles_from_env()
    test_apply_to_scope_is_cookie_free()
    test_bola()
    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL BOLA + AUTH TESTS PASSED ✅")
