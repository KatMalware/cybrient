"""Regression: false-positive fixes for SSRF and NoSQLi detectors.

SSRF: a content signal only proves SSRF when the server actually RETURNED the
internal resource (HTTP 200) and the signal isn't merely our reflected payload.
An error (4xx/5xx) echoing the payload URL is a rejection, not proof.

NoSQLi: a finding needs NoSQL-SPECIFIC evidence (Mongo signals, no SQL
signatures). A bare behavioral difference false-flagged SQLite search endpoints.

Pure-function tests (no network). Run: PYTHONPATH=. python tests/test_detector_fp.py
"""
import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scope.manager import ScopeManager
from tools.ssrf import _internal_access_hit
from tools.nosql import _nosql_confirmed
from tools.idor import _PUBLIC_RESOURCE_RE
from tools.csrf import CSRFTool


def test_ssrf_rejections_and_reflections_are_not_proof():
    # 406 error echoing the payload URL -> rejection, not SSRF.
    assert _internal_access_hit(406, '{"error":"invalid url http://127.0.0.1"}',
                                "http://127.0.0.1") is None
    # 200 but the only signal is the reflected payload -> not SSRF.
    assert _internal_access_hit(200, "blocked target: http://127.0.0.1",
                                "http://127.0.0.1") is None
    # Metadata path echoed from the payload -> not SSRF.
    assert _internal_access_hit(200, "cannot fetch /latest/meta-data/instance-id",
                                "http://169.254.169.254/latest/meta-data/instance-id") is None
    print("  [PASS] SSRF: 406/reflection no longer flagged")


def test_ssrf_real_internal_content_flags():
    assert _internal_access_hit(200, "root:x:0:0:root:/root:/bin/bash",
                                "http://169.254.169.254/") == "root:x:0:0"
    assert _internal_access_hit(200, "ami-id: ami-0abc", "http://evil.com") == "ami-id"
    print("  [PASS] SSRF: genuine returned internal content still flags")


def test_nosql_requires_mongo_not_sql():
    assert _nosql_confirmed('{"error":"MongoError: bad operator"}') is True
    # SQLite search variation, no Mongo evidence -> not NoSQLi.
    assert _nosql_confirmed('{"results":[1,2,3,4,5,6]}') is False
    # SQL error that happens to contain "objectid" -> it's SQL, not NoSQLi.
    assert _nosql_confirmed('SQL syntax error near objectid') is False
    print("  [PASS] NoSQLi: requires Mongo evidence, excludes SQL backends")


def test_idor_public_resource_filter():
    # Public catalogs -> excluded (reading them is not a privilege violation).
    for p in ("/api/Products/1", "/posts/5", "/articles/9", "/catalog/2",
              "/search/x", "/reviews/3", "/categories/1"):
        assert _PUBLIC_RESOURCE_RE.search(p), f"should exclude public {p}"
    # User-owned resources -> NOT excluded (real IDOR candidates).
    for p in ("/api/Users/1", "/rest/basket/2", "/api/orders/7", "/account/3",
              "/api/Feedbacks/1", "/profile/4", "/api/Cards/2"):
        assert not _PUBLIC_RESOURCE_RE.search(p), f"should keep user-owned {p}"
    print("  [PASS] IDOR public-resource filter: catalogs excluded, user-owned kept")


class _JwtApi(BaseHTTPRequestHandler):
    """Bearer/JWT API: NO session cookie -> CSRF does not apply."""
    def log_message(self, *a):
        pass

    def _send(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"app":"spa"}')

    do_GET = do_POST = lambda self: self._send()


class _CookieCsrf(BaseHTTPRequestHandler):
    """Cookie-session app whose state-changing POST grants a credentialed
    cross-origin response -> real CORS-based CSRF."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "session=abc; Path=/")
        self.end_headers()
        self.wfile.write(b'{"app":"spa"}')

    def do_POST(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "http://evil.com")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')


async def _csrf_candidate(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    s = ScopeManager(allowed_hosts=["127.0.0.1"])
    r = await CSRFTool(s).execute(base)
    return r.get("candidate")


def test_csrf_requires_cookie_auth():
    assert asyncio.run(_csrf_candidate(_JwtApi)) is False, \
        "Bearer/JWT API (no session cookie) must NOT be flagged for CSRF"
    assert asyncio.run(_csrf_candidate(_CookieCsrf)) is True, \
        "cookie-session app with credentialed wildcard CORS must be flagged"
    print("  [PASS] CSRF: JWT API not flagged; cookie + credentialed-CORS flagged")


if __name__ == "__main__":
    try:
        test_ssrf_rejections_and_reflections_are_not_proof()
        test_ssrf_real_internal_content_flags()
        test_nosql_requires_mongo_not_sql()
        test_idor_public_resource_filter()
        test_csrf_requires_cookie_auth()
        print("\n  ALL DETECTOR-FP TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
