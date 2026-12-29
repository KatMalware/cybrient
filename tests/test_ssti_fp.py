"""Regression: SSTI false positive on a catch-all SPA (tools/ssti.py).

Reproduces the codingx-mu.vercel.app finding: a STATIC Vercel SPA returns the
same index.html for every request. Short canary expecteds ("class","os","6")
appear in that HTML (class=, digits), while the literal payload isn't reflected,
so the tool wrongly reported *critical* SSTI. The baseline differential fixes it:
the expected value must appear ONLY after injection, not already in the page.

Full execute() path via httpx.MockTransport, no network.
Run: PYTHONPATH=. python tests/test_ssti_fp.py
"""
import asyncio
import sys

import httpx

import tools.ssti as ssti_mod
from tools.ssti import SSTITool


class FakeScope:
    cookie = None
    auth_header_name = "Cookie"

    def is_allowed(self, _u):
        return True


def _run(handler):
    # Patch make_client's inner transport so the ScopeGuardTransport stays in
    # the request path while no real network is touched.
    orig = ssti_mod.make_client

    def patched(scope, *a, **kw):
        kw["inner"] = httpx.MockTransport(handler)
        return orig(scope, *a, **kw)

    ssti_mod.make_client = patched
    try:
        return asyncio.run(SSTITool(FakeScope()).execute("https://t/x", parameter="q"))
    finally:
        ssti_mod.make_client = orig


def _catchall_handler(request):
    # Every request → the same SPA shell containing class=, "os", a digit "6"
    # (the weak canary expecteds) but NOT "49"/"7777777".
    return httpx.Response(200, headers={"content-type": "text/html"},
                          text='<div class="app">os module v6</div>')


def _real_ssti_handler(request):
    q = (httpx.QueryParams(request.url.query).get("q") or "")
    if "{{7*7}}" in q:                      # server-side template actually evaluates
        return httpx.Response(200, text="<div>result: 49</div>")
    return httpx.Response(200, text="<div>result: hello</div>")  # baseline / others


def test_catchall_spa_not_flagged():
    res = _run(_catchall_handler)
    assert res["candidate"] is False and res["validated"] is False, res.get("reason")
    print("  [PASS] catch-all SPA (class=/os/6 in page) → NOT flagged (was critical FP)")


def test_real_ssti_still_detected():
    res = _run(_real_ssti_handler)
    assert res["candidate"] is True, res
    assert any(t.get("triggered") and t.get("expected") == "49" for t in res["tests"])
    print("  [PASS] real SSTI ({{7*7}}→49 absent from baseline) still detected")


if __name__ == "__main__":
    try:
        test_catchall_spa_not_flagged()
        test_real_ssti_still_detected()
        print("\n  ALL SSTI-FP TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
