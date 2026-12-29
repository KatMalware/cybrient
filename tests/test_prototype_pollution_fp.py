"""Regression: prototype-pollution over-promotion (tools/prototype_pollution.py).

Reproduces the noteboat.store finding: the tool marked the scan `validated=True`
(→ high severity) merely because the injected `__proto__[marker]=polluted` query
string was *reflected* in the response. Reflection is not pollution — every SPA
echoes its query string — so this was a false positive promoted to high.

After the fix: (A) reflection into an HTML page → NO finding; (B) a real gadget
crash (5xx + PP error signature) → validated; (C) reflection into a JSON API →
candidate/suspected only, never validated.

Full execute() path via httpx.MockTransport, no network.
Run: PYTHONPATH=. python tests/test_prototype_pollution_fp.py
"""
import asyncio
import sys

import httpx

import tools.prototype_pollution as pp_mod
from tools.prototype_pollution import PrototypePollutionTool
from recon.baseline import CatchAllBaseline


class FakeScope:
    def __init__(self):
        self.catchall = _inactive()
        self._catchall_lock = None
        self.cookie = None
        self.auth_header_name = "Cookie"

    def is_allowed(self, _u):
        return True


def _inactive():
    bl = CatchAllBaseline()
    bl.probed = True          # probed, no catch-all → matches() always False
    return bl


def _run(handler):
    # Patch make_client's inner transport so the ScopeGuardTransport stays in
    # the request path while no real network is touched.
    orig = pp_mod.make_client

    def patched(scope, *a, **kw):
        kw["inner"] = httpx.MockTransport(handler)
        return orig(scope, *a, **kw)

    pp_mod.make_client = patched
    try:
        return asyncio.run(
            PrototypePollutionTool(FakeScope()).execute(url="https://www.noteboat.store/"))
    finally:
        pp_mod.make_client = orig


def _html_reflect_handler(request):
    # The SPA echoes the query string (incl. the marker) into its HTML shell.
    q = request.url.query.decode() if isinstance(request.url.query, bytes) else str(request.url.query)
    return httpx.Response(200, headers={"content-type": "text/html"},
                          text=f"<html><body>path {q} polluted</body></html>")


def _gadget_crash_handler(request):
    q = str(request.url.query)
    if "proto" in q.lower() or b"__proto__" in (request.content or b""):
        return httpx.Response(500, text="TypeError: handler is not a function at Object.<anonymous>")
    return httpx.Response(200, json={"ok": True})


def _json_reflect_handler(request):
    return httpx.Response(200, json={"echo": "__proto__[cybrientPP9f3a]=polluted"})


def test_a_html_reflection_not_flagged():
    res = _run(_html_reflect_handler)
    assert res["success"] is True
    assert res["candidate"] is False and res["validated"] is False, res
    assert res["evidence"] == [], res["evidence"]
    print("  [PASS] marker reflected into HTML → NOT flagged (was validated/high FP)")


def test_b_gadget_crash_validated():
    res = _run(_gadget_crash_handler)
    assert res["validated"] is True, res
    assert any(e.get("signal") == "prototype_error" for e in res["evidence"]), res["evidence"]
    print("  [PASS] 5xx gadget crash → validated (the real signal)")


def test_c_json_reflection_candidate_only():
    res = _run(_json_reflect_handler)
    assert res["candidate"] is True and res["validated"] is False, res
    assert any(e.get("signal") == "marker_reflected_json" for e in res["evidence"]), res["evidence"]
    assert "NOT proven" in res["reason"]
    print("  [PASS] JSON reflection → suspected candidate only, never validated")


if __name__ == "__main__":
    try:
        test_a_html_reflection_not_flagged()
        test_b_gadget_crash_validated()
        test_c_json_reflection_candidate_only()
        print("\n  ALL PROTOTYPE-POLLUTION FP TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
