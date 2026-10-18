"""Regression: OAST collaborator loop (oast/).

Proves the out-of-band confirmation mechanism end-to-end with no external infra:
a client mints a token + callback URL, a simulated vulnerable target fetches it,
the server records the interaction, and the client correlates it back to the
token. Also: a non-triggering token stays unconfirmed (no false confirmation),
and tokens don't cross-correlate. Run: PYTHONPATH=. python tests/test_oast.py
"""
import asyncio
import sys

import httpx

from oast import OASTServer, OASTClient
from oast.client import from_env


def test_callback_confirms():
    async def run():
        with OASTServer() as srv:
            client = OASTClient(server=srv, poll_tries=5, poll_delay=0.05)
            token = client.new_token()
            cb = client.payload_url(token)
            assert client.confirmed(token) is False      # nothing yet
            # simulate a vulnerable target reaching out to the callback URL
            async with httpx.AsyncClient() as c:
                await c.get(cb)
            ok = await client.wait_confirmed(token)
            assert ok is True
            inter = client.interactions(token)
            assert inter and inter[0]["token"] == token and inter[0]["method"] == "GET"
            return True
    assert asyncio.run(run())
    print("  [PASS] target callback recorded + correlated to its token (blind confirm)")


def test_no_callback_not_confirmed():
    async def run():
        with OASTServer() as srv:
            client = OASTClient(server=srv, poll_tries=3, poll_delay=0.03)
            token = client.new_token()
            # no target fetch happens
            return await client.wait_confirmed(token)
    assert asyncio.run(run()) is False
    print("  [PASS] no out-of-band interaction → NOT confirmed (no false positive)")


def test_tokens_do_not_cross_correlate():
    async def run():
        with OASTServer() as srv:
            client = OASTClient(server=srv)
            t1, t2 = client.new_token(), client.new_token()
            async with httpx.AsyncClient() as c:
                await c.get(client.payload_url(t1))
            return client.confirmed(t1), client.confirmed(t2)
    c1, c2 = asyncio.run(run())
    assert c1 is True and c2 is False
    print("  [PASS] token isolation: one payload's hit doesn't confirm another token")


def test_remote_poll_endpoint():
    # The /_oast/poll control endpoint feeds a remote (base_url) client.
    async def run():
        with OASTServer() as srv:
            injector = OASTClient(server=srv)
            remote = OASTClient(base_url=srv.base_url)   # polls over HTTP
            token = remote.new_token()
            async with httpx.AsyncClient() as c:
                await c.get(injector.payload_url(token))
            return remote.confirmed(token)
    assert asyncio.run(run()) is True
    print("  [PASS] remote client confirms via /_oast/poll HTTP endpoint")


def test_from_env():
    assert from_env({}) is None
    c = from_env({"CYBRIENT_OAST_URL": "http://collab.example:8081"})
    assert c is not None and c.base_url == "http://collab.example:8081"
    print("  [PASS] from_env builds a client only when CYBRIENT_OAST_URL is set")


if __name__ == "__main__":
    tests = [test_callback_confirms, test_no_callback_not_confirmed,
             test_tokens_do_not_cross_correlate, test_remote_poll_endpoint, test_from_env]
    try:
        for t in tests:
            t()
        print("\n  ALL OAST TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
