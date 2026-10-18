"""Acceptance tests for context-aware test selection + cookie-free auth.

Covers: endpoint classification, the applicability matrix (right tests per
endpoint, irrelevant ones skipped with reasons), inventory dedup / param-
location preservation, IDOR blocked without two identities, and a request-state
audit proving the default pass sends no Cookie header.

    PYTHONPATH=. python tests/test_context_aware.py
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scope.manager import ScopeManager
from tools.http_headers import build_headers
from tools.xss import XSSTool
from agent.endpoint_inventory import build_inventory, Endpoint, Param, QUERY, FORM
from agent import applicability as A
from tests.mocks.vuln_app import start_mock_server, saw_cookie

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


def ep(url, method="GET", params=()):
    e = Endpoint(url=url, method=method, path=url.split("//", 1)[-1].split("/", 1)[-1],
                 params=params)
    # path should start with '/'
    from urllib.parse import urlparse
    e.path = urlparse(url).path or "/"
    e.classification = A.classify(e)
    return e


def tools_planned(e):
    return {d.tool for d in A.plan_for_endpoint(e) if d.status == "planned"}


def tools_blocked(e):
    return {d.tool for d in A.plan_for_endpoint(e) if d.status == "blocked"}


# ------------------------------------------------------------------ classify
def test_classification():
    check(A.classify(ep("http://t/app.js")) == A.STATIC, "static: /app.js → static")
    check(A.classify(ep("http://t/login", "POST",
          (Param("email", FORM), Param("password", FORM)))) == A.LOGIN,
          "login: /login + email/password → login")
    check(A.classify(ep("http://t/search", params=(Param("q", QUERY),))) == A.SEARCH,
          "search: /search?q → search")
    check(A.classify(ep("http://t/api/users/42")) == A.OBJECT_LOOKUP,
          "object: /api/users/42 → object_lookup")
    check(A.classify(ep("http://t/upload", "POST")) == A.FILE_UPLOAD,
          "upload: POST /upload → file_upload")
    check(A.classify(ep("http://t/redirect", params=(Param("url", QUERY),))) == A.REDIRECT,
          "redirect: ?url= → redirect")
    check(A.classify(ep("http://t/admin/panel")) == A.ADMIN, "admin: /admin → admin")
    check(A.classify(ep("http://t/graphql")) == A.GRAPHQL, "graphql → graphql")


# ------------------------------------------------------------- applicability
def test_matrix():
    # Static: nothing.
    check(tools_planned(ep("http://t/main.css")) == set(),
          "static asset → NO tests planned")

    # Search with controllable param: xss + sqli selected.
    s = tools_planned(ep("http://t/search", params=(Param("q", QUERY),)))
    check("xss" in s and "sqli" in s, "search(q) → xss + sqli planned")

    # Login: auth + sqli on creds; NOT idor; xss skipped.
    login = ep("http://t/login", "POST", (Param("email", FORM), Param("password", FORM)))
    lp = tools_planned(login)
    check("auth" in lp, "login → auth planned")
    check("sqli" in lp, "login → sqli on credential field planned")
    check("bola" not in lp, "login → bola NOT planned")
    check("xss" not in lp, "login → xss NOT planned (no reflected context)")

    # Object lookup WITHOUT identities: bola blocked, not planned.
    # (use a neutral resource path — 'orders' would classify as transaction)
    obj = ep("http://t/api/records", params=(Param("id", QUERY),))
    check("bola" in tools_blocked(obj),
          "object_lookup → bola BLOCKED without 2 identities")
    check("bola" not in tools_planned(obj),
          "object_lookup → bola NOT fired without identities")
    check("sqli" in tools_planned(obj), "object_lookup(id) → sqli planned")

    # Object lookup WITH 2 identities: BOLA planned.
    bola_planned = {d.tool for d in A.plan_for_endpoint(obj, identities=2)
                    if d.status == "planned"}
    check("bola" in bola_planned, "object_lookup + 2 identities → bola planned")

    # File download with path param → lfi.
    dl = tools_planned(ep("http://t/download", params=(Param("file", QUERY),)))
    check("lfi" in dl, "download(file) → lfi planned")

    # Unknown → only low-risk fingerprint/headers, no injection.
    unk = tools_planned(ep("http://t/widget/render"))
    check("sqli" not in unk and "xss" not in unk,
          "unknown → no injection fan-out")
    check("fingerprint" in unk or "headers" in unk,
          "unknown → low-risk fingerprint/headers only")


# ---------------------------------------------------------------- inventory
def test_inventory_dedup_and_locations():
    surface = {
        "forms": [
            {"action": "http://t/login", "method": "POST",
             "parameters": ["email", "password", "submit"]},
        ],
        "api_inventory": [
            {"url": "http://t/api/search", "method": "GET",
             "query_parameters": ["q"]},
        ],
        "api_endpoints": ["/admin", "/admin"],  # duplicate path
        "endpoints": [], "pages": [],
    }
    inv = build_inventory(surface, "http://t")
    paths = sorted(e.path for e in inv)
    check(paths.count("/admin") == 1, "inventory dedups duplicate /admin")
    login = next(e for e in inv if e.path == "/login")
    check(login.method == "POST", "inventory preserves POST method")
    locs = {p.name: p.location for p in login.params}
    check(locs.get("email") == FORM, "inventory preserves form param location")
    # NON_INJECTABLE 'submit' must not be chosen as an injection target.
    tp = tools_planned(login)
    check("sqli" in tp, "login form still gets sqli on a real credential field")
    for d in A.plan_for_endpoint(login):
        if d.param:
            check(d.param.lower() != "submit", "policy never targets 'submit'")
            break


# ------------------------------------------------- cookie-free request audit
def test_cookie_free_default():
    # build_headers must not emit a Cookie when the scope has none.
    h_none = build_headers(ScopeManager(["t"]))
    check("Cookie" not in h_none, "build_headers: no Cookie when scope has none")
    sc = ScopeManager(["t"]); sc.cookie = "session=abc"
    check("Cookie" in build_headers(sc), "build_headers: Cookie present when configured")

    # Live audit: a tool run with a cookie-free scope sends no Cookie header.
    async def _run():
        base, httpd = start_mock_server()
        try:
            tool = XSSTool(ScopeManager(["127.0.0.1"]))  # no cookie configured
            await tool.execute(url=f"{base}/reflect?q=x", parameter="q")
        finally:
            httpd.shutdown()
        return saw_cookie()
    sent_cookie = asyncio.run(_run())
    check(sent_cookie is False, "request-state audit: default pass sent NO Cookie header")


if __name__ == "__main__":
    test_classification()
    test_matrix()
    test_inventory_dedup_and_locations()
    test_cookie_free_default()

    print("\n  --- dry-run plan sample ---")
    surf = {
        "forms": [{"action": "http://t/login", "method": "POST",
                   "parameters": ["email", "password"]}],
        "api_inventory": [{"url": "http://t/api/search", "method": "GET",
                           "query_parameters": ["q"]}],
        "api_endpoints": ["/admin", "/style.css", "/api/orders"],
        "endpoints": [], "pages": [],
    }
    print(A.plan_report(build_inventory(surf, "http://t")))

    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL CONTEXT-AWARE TESTS PASSED ✅")
