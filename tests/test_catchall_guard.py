"""Integration test: catch-all/soft-404 guard + evidence-based IDOR/biz-logic.

Spins up two local servers:
  * catch-all: every path -> 200 + identical index.html (simulates Vercel SPA)
  * real API : random paths -> 404; /rest/basket/N and /api/Users/N -> distinct JSON

Asserts the former produces NO false positives and the latter still detects real IDOR.
Run:  PYTHONPATH=<project> python test_catchall_guard.py
"""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scope.manager import ScopeManager
from recon import baseline
from tools.idor import IDORTool
from tools.business_logic import BusinessLogicTool
from tools.headers import HeaderSecurityTool

SPA_HTML = (
    b'<!doctype html><html class="dark"><head><title>DSA Platform</title>'
    b'<meta name="description" content="coding platform"></head>'
    b'<body data-reactroot><div id="root"></div></body></html>'
)


class CatchAll(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        # Every path returns the same 200 HTML (+ an etag containing "f5" to
        # mimic the Vercel hash that false-matched the F5 CVE signature).
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("etag", 'W/"f5a1b2c3d4"')
        self.end_headers()
        self.wfile.write(SPA_HTML)


class RealAPI(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        # /rest/basket/N and /api/Users/N -> distinct-length JSON objects
        for prefix in ("/rest/basket/", "/api/Users/", "/api/Products/"):
            if path.startswith(prefix) and path[len(prefix):].isdigit():
                n = int(path[len(prefix):])
                products = [{"id": i, "name": "p" * (i + n)} for i in range(n + 1)]
                return self._json({"status": "success",
                                   "data": {"id": n, "Products": products}})
        if path in ("/api/Users/", "/rest/products/search"):
            return self._json({"status": "success",
                               "data": [{"id": 1, "email": "a@b.c"}]})
        # Everything else is a genuine 404 (NOT a catch-all).
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"error":"not found"}')


class HybridAPI(BaseHTTPRequestHandler):
    """The Juice-Shop shape: unknown routes -> 200 index.html (front-end
    catch-all), but /api/Products/<n> and /rest/basket/<n> ARE a real JSON API
    with distinct per-id objects. The catch-all must NOT suppress real IDOR."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        import re as _re
        path = self.path.split("?")[0]
        m = _re.match(r"^/(api/Products|rest/basket)/(\d+)$", path)
        if m:
            n = int(m.group(2))
            body = json.dumps({"status": "success",
                               "data": {"id": n, "name": "x" * (n + 5),
                                        "items": list(range(n + 1))}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        # front-end catch-all: unknown route -> index.html 200
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(SPA_HTML)


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def new_scope():
    return ScopeManager(allowed_hosts=["127.0.0.1"])


async def main():
    _, p_spa = serve(CatchAll)
    _, p_api = serve(RealAPI)
    spa = f"http://127.0.0.1:{p_spa}"
    api = f"http://127.0.0.1:{p_api}"

    results = []

    def check(name, cond):
        results.append((name, cond))
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")

    # --- 1. baseline detection ---
    print("1. Baseline fingerprint")
    s_spa = new_scope()
    bl_spa = await baseline.ensure(s_spa, spa, {})
    check("catch-all site detected as active", bl_spa.active is True)
    check("catch-all matches an arbitrary 200 HTML page",
          bl_spa.matches(200, SPA_HTML.decode(), "text/html"))

    s_api = new_scope()
    bl_api = await baseline.ensure(s_api, api, {})
    check("real API site NOT flagged as catch-all", bl_api.active is False)

    # --- 2. IDOR against catch-all => no false positive ---
    print("2. IDOR on catch-all SPA (expect NO finding)")
    idor_spa = IDORTool(s_spa)
    r = await idor_spa.execute(f"{spa}/api/Products/1", parameter="id")
    check("IDOR candidate is False", r.get("candidate") is False)
    check("no path_idor findings", not r.get("path_idor"))
    check("no list_exposure findings", not r.get("list_exposure"))

    # --- 3. IDOR against real API => real finding survives ---
    print("3. IDOR on real JSON API (expect detection)")
    idor_api = IDORTool(s_api)
    r = await idor_api.execute(f"{api}/api/Users/1", parameter="id")
    check("real path-based IDOR still detected",
          r.get("candidate") is True and len(r.get("path_idor") or []) >= 1)

    # --- 4. business logic gating ---
    print("4. Business-logic tool")
    bl_tool_spa = BusinessLogicTool(s_spa)
    r = await bl_tool_spa.execute(spa)
    check("skipped on catch-all (no findings)",
          r.get("candidate") is False and "skipped" in r.get("reason", "").lower())

    bl_tool_api = BusinessLogicTool(s_api)
    r = await bl_tool_api.execute(api)
    check("real cross-user basket access still detected",
          r.get("candidate") is True
          and any(f["type"] == "cross_user_basket_access" for f in r.get("findings", [])))

    # --- 5. headers suppression on catch-all non-root ---
    print("5. Header audit")
    hdr = HeaderSecurityTool(s_spa)
    r = await hdr.execute(f"{spa}/logs")
    check("header finding suppressed on catch-all /logs path",
          r.get("catchall") is True and not r.get("missing_headers"))

    # --- 6. hybrid app: front-end catch-all + REAL API (Juice Shop shape) ---
    print("6. Hybrid app (front-end catch-all + REAL JSON API)")
    _, p_hy = serve(HybridAPI)
    hy = f"http://127.0.0.1:{p_hy}"
    s_hy = new_scope()
    bl_hy = await baseline.ensure(s_hy, hy, {})
    check("front-end catch-all detected active", bl_hy.active is True)
    idor_hy = IDORTool(s_hy)
    # Use a USER-OWNED resource (/rest/basket), not a public catalog (/api/Products
    # is now correctly excluded as public).
    r = await idor_hy.execute(f"{hy}/rest/basket/1", parameter="id")
    check("path-IDOR STILL detected despite catch-all (no false negative)",
          r.get("candidate") is True and len(r.get("path_idor") or []) >= 1)

    print()
    passed = sum(1 for _, c in results if c)
    total = len(results)
    print(f"RESULT: {passed}/{total} checks passed")
    return passed == total


if __name__ == "__main__":
    ok = asyncio.run(main())
    raise SystemExit(0 if ok else 1)
