"""Regression: scope enforcement at the network boundary (core/safe_http.py).

Proves the agent cannot be walked off-scope or into cloud metadata by a
target's redirect (the gap where is_allowed() only checked the FIRST url while
tools followed redirects). End-to-end, no network: an inner MockTransport plays
the target, and ScopeGuardTransport must block each off-scope / metadata hop.

Run: PYTHONPATH=. python tests/test_safe_http.py
"""
import asyncio
import sys

import httpx

from core.safe_http import (make_client, in_scope, host_is_blocked,
                            ScopeGuardTransport)


class FakeScope:
    def __init__(self, hosts):
        self.allowed_hosts = set(hosts)
        self.deny_hosts = set()


def test_in_scope_pure():
    s = FakeScope(["target.test"])
    assert in_scope(s, "https://target.test/x") is True
    assert in_scope(s, "https://evil.test/x") is False
    assert in_scope(s, "https://target.test") is True
    assert in_scope(None, "https://anything/") is True   # no scope → allow
    print("  [PASS] in_scope(): allowlist enforced, no side effects")


def test_metadata_and_private_ip_blocking():
    # Cloud metadata is ALWAYS blocked, even for an allowlisted host.
    assert host_is_blocked("169.254.169.254", allowlisted=True) is True
    assert host_is_blocked("100.100.100.200", allowlisted=True) is True   # Alibaba
    # Link-local range blocked.
    assert host_is_blocked("169.254.10.9") is True
    # Public IP fine.
    assert host_is_blocked("93.184.216.34") is False
    # Private/loopback allowed by default (authorized localhost labs!), blocked
    # only when block_private AND not allowlisted.
    assert host_is_blocked("127.0.0.1") is False
    assert host_is_blocked("10.0.0.5", block_private=True, allowlisted=False) is True
    assert host_is_blocked("10.0.0.5", block_private=True, allowlisted=True) is False
    print("  [PASS] metadata always blocked; private/loopback allowed for labs")


def _mk_client(scope, handler, **kw):
    return make_client(scope, inner=httpx.MockTransport(handler), **kw)


def test_offscope_request_blocked():
    scope = FakeScope(["target.test"])

    def handler(req):   # should never be reached for an off-scope host
        return httpx.Response(200, text="SHOULD-NOT-HAPPEN")

    async def run():
        async with _mk_client(scope, handler) as c:
            r = await c.get("https://evil.test/data")
            return r

    r = asyncio.run(run())
    assert r.status_code == 403 and r.headers.get("x-cybrient-scope") == "blocked", r.status_code
    assert "out-of-scope" in r.json()["reason"]
    print("  [PASS] direct off-scope request → 403 block (inner transport never hit)")


def test_redirect_hop_to_offscope_blocked():
    """THE core guarantee: in-scope URL that 302s to an off-scope host must be
    blocked on the SECOND hop — httpx re-dispatches it through the guard."""
    scope = FakeScope(["target.test"])

    def handler(req):
        if req.url.host == "target.test":
            # target redirects us off-scope (classic SSRF / scope escape)
            return httpx.Response(302, headers={"location": "https://evil.test/secret"})
        return httpx.Response(200, text="LEAKED FROM evil.test")

    async def run():
        async with _mk_client(scope, handler, follow_redirects=True) as c:
            return await c.get("https://target.test/go")

    r = asyncio.run(run())
    assert r.status_code == 403, f"redirect hop not blocked: {r.status_code}"
    assert r.headers.get("x-cybrient-scope") == "blocked"
    assert "LEAKED" not in r.text
    print("  [PASS] in-scope → off-scope REDIRECT hop blocked (the real fix)")


def test_redirect_to_metadata_blocked():
    # Redirect to the metadata IP: not allowlisted → blocked (as off-scope).
    scope = FakeScope(["target.test"])

    def handler(req):
        if req.url.host == "target.test":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, text="iam-credentials")

    async def run():
        async with _mk_client(scope, handler) as c:
            return await c.get("https://target.test/go")

    r = asyncio.run(run())
    assert r.status_code == 403 and r.headers.get("x-cybrient-scope") == "blocked"
    assert "iam-credentials" not in r.text
    print("  [PASS] redirect to 169.254.169.254 metadata blocked (off-scope)")


def test_metadata_guard_not_bypassable_by_allowlist():
    # Even if someone allowlists the metadata IP, the hard metadata guard wins.
    scope = FakeScope(["169.254.169.254"])

    def handler(req):
        return httpx.Response(200, text="iam-credentials")

    async def run():
        async with _mk_client(scope, handler) as c:
            return await c.get("http://169.254.169.254/latest/meta-data/")

    r = asyncio.run(run())
    assert r.status_code == 403 and "metadata" in r.json()["reason"], r.text
    assert "iam-credentials" not in r.text
    print("  [PASS] metadata guard fires even when the IP is allowlisted (not bypassable)")


def test_inscope_passes_through():
    scope = FakeScope(["target.test"])

    def handler(req):
        return httpx.Response(200, text="ok")

    async def run():
        async with _mk_client(scope, handler) as c:
            return await c.get("https://target.test/health")

    r = asyncio.run(run())
    assert r.status_code == 200 and r.text == "ok"
    print("  [PASS] in-scope request passes through to the real transport")


if __name__ == "__main__":
    tests = [test_in_scope_pure, test_metadata_and_private_ip_blocking,
             test_offscope_request_blocked, test_redirect_hop_to_offscope_blocked,
             test_redirect_to_metadata_blocked, test_metadata_guard_not_bypassable_by_allowlist,
             test_inscope_passes_through]
    try:
        for t in tests:
            t()
        print("\n  ALL SAFE-HTTP TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
