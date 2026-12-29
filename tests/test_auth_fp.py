"""Regression: auth-tool false positives on a catch-all SPA (tools/auth.py).

Reproduces the noteboat.store finding: a Next.js/Vercel site returns its
index.html with HTTP 200 for EVERY path, so POSTing a 1-char password to
/register got 200+HTML and the tool wrongly reported "registration accepted a
1-character password" (×6, once per guessed admin path). After the fix the
auth tool must: (A) emit NO findings against a catch-all SPA, (B) still catch a
genuinely weak password policy + missing rate limiting on a real JSON API, and
(C) never flag weak-password on a bare 200+HTML page even with no catch-all.

Full execute() path via httpx.MockTransport, no network.
Run: PYTHONPATH=. python tests/test_auth_fp.py
"""
import asyncio
import sys

import httpx

import tools.auth as auth_mod
from tools.auth import AuthTool
from recon.baseline import CatchAllBaseline, _Sig, _norm_ctype, _body_hash

SPA_HTML = ('<!DOCTYPE html><html lang="en" class="inter_c15e96cb-module">'
            '<head><meta charSet="utf-8"/><title>Noteboat</title></head>'
            '<body><div id="__next"></div></body></html>')


class FakeScope:
    def __init__(self, catchall):
        self.catchall = catchall
        self._catchall_lock = None
        self.cookie = None
        self.auth_header_name = "Cookie"

    def is_allowed(self, _url):
        return True


def _spa_catchall():
    bl = CatchAllBaseline()
    bl.active = True
    bl.probed = True
    bl.signatures = [_Sig(200, _norm_ctype("text/html"), len(SPA_HTML), _body_hash(SPA_HTML))]
    return bl


def _inactive_baseline():
    bl = CatchAllBaseline()
    bl.probed = True   # probed but no catch-all found → matches() always False
    return bl


def _run_auth(scope, handler):
    """Run AuthTool.execute with its scope-guarded client routed through
    MockTransport (patches make_client's inner transport, so the
    ScopeGuardTransport is still exercised)."""
    orig = auth_mod.make_client

    def patched(scope, *a, **kw):
        kw["inner"] = httpx.MockTransport(handler)
        return orig(scope, *a, **kw)

    auth_mod.make_client = patched
    try:
        return asyncio.run(AuthTool(scope).execute(url="https://www.noteboat.store/"))
    finally:
        auth_mod.make_client = orig


def _spa_handler(request):
    # Every path → the SPA index.html with HTTP 200 (the catch-all).
    return httpx.Response(200, headers={"content-type": "text/html"}, text=SPA_HTML)


def _real_api_handler(request):
    path = request.url.path
    if "/register" in path or "/Users" in path:          # weak password accepted
        return httpx.Response(201, json={"id": 1, "email": "x", "token": "t"})
    if "login" in path:                                   # real login API, no 429
        return httpx.Response(200, json={"error": "invalid credentials"})
    return httpx.Response(404, json={})


def _html_no_catchall_handler(request):
    # 200 + HTML but NOT a detected catch-all — the json/html guard alone must
    # still prevent the weak-password FP.
    path = request.url.path
    if "/register" in path or "/Users" in path or "login" in path:
        return httpx.Response(200, headers={"content-type": "text/html"},
                              text="<html><body>page</body></html>")
    return httpx.Response(404, text="")


def test_a_no_findings_on_catchall_spa():
    res = _run_auth(FakeScope(_spa_catchall()), _spa_handler)
    assert res["success"] is True
    assert res["findings"] == [], res["findings"]
    assert res["candidate"] is False and res["validated"] is False
    # finding anchored to the host (dedup fix), not the probed path
    assert res["url"] == "https://www.noteboat.store"
    print("  [PASS] catch-all SPA → 0 auth findings (weak-pwd + rate-limit FPs gone)")


def test_b_real_api_true_positives_preserved():
    res = _run_auth(FakeScope(_inactive_baseline()), _real_api_handler)
    types = {f["type"] for f in res["findings"]}
    assert "weak_password_policy" in types, res["findings"]
    assert "missing_rate_limiting" in types, res["findings"]
    assert res["validated"] is True  # weak_password_policy is a strong signal
    print("  [PASS] real JSON API → weak-password + missing-rate-limit still detected")


def test_c_html_200_without_catchall_still_safe():
    res = _run_auth(FakeScope(_inactive_baseline()), _html_no_catchall_handler)
    types = {f["type"] for f in res["findings"]}
    assert "weak_password_policy" not in types, res["findings"]
    assert "missing_rate_limiting" not in types, res["findings"]
    print("  [PASS] bare 200+HTML (no catch-all) → json/html guard blocks the FP")


if __name__ == "__main__":
    try:
        test_a_no_findings_on_catchall_spa()
        test_b_real_api_true_positives_preserved()
        test_c_html_200_without_catchall_still_safe()
        print("\n  ALL AUTH-FP TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
