"""Regression: network-boundary safety governor (core/safe_http + scope).

Industry safety controls enforced on every request/redirect at the transport:
request budget, wall-clock deadline, global rate limit, and a kill switch —
shared across all per-tool clients via the scope object. Deterministic, no
network (inner MockTransport). Run: PYTHONPATH=. python tests/test_governor.py
"""
import asyncio
import sys
import time

import httpx

from core.safe_http import make_client
from scope.manager import ScopeManager


def _client(scope, handler):
    return make_client(scope, inner=httpx.MockTransport(handler))


def _ok(_req):
    return httpx.Response(200, text="ok")


def test_request_budget_enforced():
    scope = ScopeManager(allowed_hosts=["t.test"], request_budget=3)

    async def run():
        sent, blocked = 0, 0
        async with _client(scope, _ok) as c:
            for _ in range(6):
                r = await c.get("https://t.test/x")
                if r.status_code == 200:
                    sent += 1
                elif r.headers.get("x-cybrient-scope") == "governor":
                    blocked += 1
        return sent, blocked

    sent, blocked = asyncio.run(run())
    assert sent == 3 and blocked == 3, (sent, blocked)
    assert scope.aborted is True
    assert "budget" in scope.governor_status()["kill_reason"]
    print("  [PASS] request budget: 3 allowed, rest refused (429), scan aborted")


def test_kill_switch():
    scope = ScopeManager(allowed_hosts=["t.test"])

    async def run():
        async with _client(scope, _ok) as c:
            a = await c.get("https://t.test/1")
            scope.kill("user interrupt")          # trip the switch mid-scan
            b = await c.get("https://t.test/2")
            return a.status_code, b.status_code

    a, b = asyncio.run(run())
    assert a == 200 and b == 429, (a, b)
    assert "user interrupt" in scope.governor_status()["kill_reason"]
    print("  [PASS] kill switch: requests after kill() are refused")


def test_deadline():
    scope = ScopeManager(allowed_hosts=["t.test"])
    scope.deadline_ts = time.monotonic() - 1  # already past

    async def run():
        async with _client(scope, _ok) as c:
            return await c.get("https://t.test/x")

    r = asyncio.run(run())
    assert r.status_code == 429 and "deadline" in r.json()["reason"]
    print("  [PASS] deadline: requests after the wall-clock deadline are refused")


def test_global_rate_limit_spaces_requests():
    # 20 req/s → ~0.05s spacing; 3 requests should take >= ~0.1s (2 gaps).
    scope = ScopeManager(allowed_hosts=["t.test"], min_interval=0.05)

    async def run():
        async with _client(scope, _ok) as c:
            t0 = time.monotonic()
            for _ in range(3):
                await c.get("https://t.test/x")
            return time.monotonic() - t0

    elapsed = asyncio.run(run())
    # Lower bound: the throttle actually spaced them. Upper bound: catches the
    # regression where blocking per-request DNS inflated this to ~30s.
    assert 0.09 <= elapsed < 2.0, elapsed
    print(f"  [PASS] global rate limit spaced 3 requests over {elapsed:.3f}s (~0.1s, no DNS stall)")


def test_status_and_defaults_off():
    # No governor args → everything unlimited, nothing aborts.
    scope = ScopeManager(allowed_hosts=["t.test"])

    async def run():
        async with _client(scope, _ok) as c:
            for _ in range(5):
                await c.get("https://t.test/x")

    asyncio.run(run())
    st = scope.governor_status()
    assert st["request_budget"] is None and st["aborted"] is False
    assert st["requests_sent"] == 5 and st["seconds_remaining"] is None
    print("  [PASS] governor OFF by default: unlimited, counts requests, never aborts")


if __name__ == "__main__":
    tests = [test_request_budget_enforced, test_kill_switch, test_deadline,
             test_global_rate_limit_spaces_requests, test_status_and_defaults_off]
    try:
        for t in tests:
            t()
        print("\n  ALL GOVERNOR TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
