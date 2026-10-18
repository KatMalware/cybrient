"""Regression: unauthenticated sensitive-data exposure on discovered API routes.

info_disclosure now probes every discovered API endpoint (scope.discovered_api_urls)
with NO auth and flags responses that leak PII / secrets / an identity object —
e.g. GET /api/auth/me returning a user object without a session. This locks in
both the detection heuristic and the end-to-end wiring, and guards against
false positives on benign JSON.

Run: PYTHONPATH=. python tests/test_api_exposure.py
"""
import asyncio
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scope.manager import ScopeManager
from tools.info_disclosure import InfoDisclosureTool, _sensitive_json_hits


def test_detection_heuristic():
    assert _sensitive_json_hits('{"id":1,"email":"a@b.com","role":"USER"}', "application/json")
    assert _sensitive_json_hits('{"user":"x","access_token":"abc123"}', "application/json")
    # Benign JSON must NOT flag.
    assert not _sensitive_json_hits('{"status":"ok","count":3}', "application/json")
    # An email in an HTML page must NOT flag (only JSON API responses).
    assert not _sensitive_json_hits("<p>contact a@b.com</p>", "text/html")
    print("  [PASS] heuristic: identity/secret JSON flagged; benign JSON + HTML not")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/api/me":                 # unauth identity leak (vuln)
            self._json({"id": 1, "email": "demo@x.io", "role": "USER"})
        elif self.path == "/api/ping":             # benign
            self._json({"status": "ok"})
        else:
            self._json({"error": "not found"}, 404)


async def _integration():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    s = ScopeManager(allowed_hosts=["127.0.0.1"])
    s.discovered_api_urls = [f"{base}/api/me", f"{base}/api/ping"]
    r = await InfoDisclosureTool(s).execute(base)
    urls = [e["url"] for e in r.get("api_exposures", [])]
    assert any(u.endswith("/api/me") for u in urls), f"should flag /api/me, got {urls}"
    assert not any(u.endswith("/api/ping") for u in urls), "benign /api/ping must NOT flag"
    print("  [PASS] end-to-end: /api/me flagged, benign /api/ping not")


if __name__ == "__main__":
    try:
        test_detection_heuristic()
        asyncio.run(_integration())
        print("\n  ALL API-EXPOSURE TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
