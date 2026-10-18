"""In-process labelled target apps for the accuracy benchmark.

Two loopback HTTP servers with KNOWN ground truth:

  * VULN  — genuinely vulnerable: missing security headers, framable, reflects
            CORS Origin with credentials, raw reflected XSS, open redirect, and
            a leaked /.env. A correct tool SHOULD flag these (measures recall).
  * SAFE  — hardened catch-all: full security headers, no CORS, HTML-escaped
            reflection, internal-only redirect, catch-all 200 for every path
            (the SPA/soft-404 shape). A correct tool should flag NOTHING here
            (measures the false-positive rate).

Deterministic, offline, no dependencies beyond the stdlib.
"""
from __future__ import annotations

import html
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

_SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

_HOME = "<!doctype html><html><head><title>Bench</title></head><body><h1>Home</h1></body></html>"
_SECRETS = ("APP_ENV=production\n"
            "DB_PASSWORD=supersecret123\n"
            "AWS_SECRET_ACCESS_KEY=AKIAEXAMPLE1234567890\n"
            "JWT_SECRET=hunter2hunter2hunter2\n")


class VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _send(self, status, body="", ctype="text/html", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # Vulnerable CORS: reflect any Origin with credentials allowed.
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        # NOTE: deliberately NO security headers.
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        p = urlparse(self.path)
        path, qs = p.path, parse_qs(p.query)
        if path == "/.env":
            return self._send(200, _SECRETS, "text/plain")
        if path == "/xss":
            q = (qs.get("q", [""])[0])
            return self._send(200, f"<html><body>Results for: {q}</body></html>")  # RAW reflection
        if path == "/redirect":
            target = qs.get("url", ["/"])[0]
            return self._send(302, "", extra={"Location": target})            # open redirect
        if path == "/sqli":
            idv = qs.get("id", [""])[0]
            if "'" in idv or '"' in idv:  # error-based SQLi: quote breaks the query
                return self._send(500, "<html><body>SQL error: You have an error in "
                                        "your SQL syntax; check the manual that "
                                        "corresponds to your MySQL server version</body></html>")
            return self._send(200, "<html><body>Product 1</body></html>")
        if path == "/ssti":
            name = qs.get("name", [""])[0]
            if any(t in name for t in ("{{7*7}}", "${7*7}", "#{7*7}")):
                return self._send(200, "<html><body>Hello 49</body></html>")  # evaluated, no braces
            return self._send(200, "<html><body>Hello guest</body></html>")
        if path == "/cmd":
            val = qs.get("cmd", [""])[0]
            if "CYBRIENT_CMDI_CANARY_8X2K" in val:  # shell ran our echo → canary ALONE
                return self._send(200, "<html><body>CYBRIENT_CMDI_CANARY_8X2K</body></html>")
            return self._send(200, "<html><body>pinging host</body></html>")
        if path == "/lfi":
            f = qs.get("file", [""])[0]
            if "etc/passwd" in f or "../" in f:   # path traversal → /etc/passwd contents
                return self._send(200, "root:x:0:0:root:/root:/bin/bash\n"
                                       "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
                                  "text/plain")
            return self._send(200, "<html><body>no such file</body></html>")
        if path == "/fetch":
            # Blind SSRF: the server fetches the attacker-supplied URL (no tell
            # in the response). Restricted to loopback so the benchmark only
            # ever calls back the local OAST collaborator — never the network.
            target = qs.get("url", [""])[0]
            try:
                if (urlparse(target).hostname or "") in ("127.0.0.1", "localhost"):
                    import urllib.request
                    urllib.request.urlopen(target, timeout=2).read()
            except Exception:
                pass
            return self._send(200, "<html><body>fetched</body></html>")
        if path == "/":
            return self._send(200, _HOME)
        return self._send(404, "<html><body>not found</body></html>")

    do_POST = do_GET
    do_HEAD = do_GET


class SafeHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body="", ctype="text/html", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in _SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        # NOTE: never reflects Origin (no CORS exposure).
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        p = urlparse(self.path)
        path, qs = p.path, parse_qs(p.query)
        if path == "/xss":
            q = html.escape(qs.get("q", [""])[0])            # encoded reflection → safe
            return self._send(200, f"<html><body>Results for: {q}</body></html>")
        if path == "/redirect":
            return self._send(302, "", extra={"Location": "/"})  # internal only → safe
        # FP-tempting controls — tricky look-alikes a naive scanner flags:
        if path == "/api/echo":
            # Reflects input into a JSON value (not an executable HTML context).
            q = qs.get("q", [""])[0].replace('"', "'")
            return self._send(200, f'{{"q": "{q}"}}', "application/json")
        if path == "/cmd":
            # Reflects the full payload VERBATIM (echoes input) — reflection, not
            # execution; a correct cmdi tool must not flag this.
            return self._send(200, f"<html><body>ran: {qs.get('cmd', [''])[0]}</body></html>")
        if path == "/goto":
            # Reflects the url param in the body but does NOT redirect (no Location).
            return self._send(200, f"<html><body>link: {qs.get('url', [''])[0]}</body></html>")
        # Hardened CATCH-ALL: every other path (incl. /.env, /.git/config, random)
        # returns the same 200 home page — the SPA/soft-404 shape. No secrets.
        return self._send(200, _HOME)

    do_POST = do_GET
    do_HEAD = do_GET


def _serve(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


@contextmanager
def benchmark_apps():
    """Yield (vuln_base_url, safe_base_url); both shut down on exit."""
    vuln_srv, vuln_url = _serve(VulnHandler)
    safe_srv, safe_url = _serve(SafeHandler)
    try:
        yield vuln_url, safe_url
    finally:
        for s in (vuln_srv, safe_srv):
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass
