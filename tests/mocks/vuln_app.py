"""Dependency-free mock web app for XSS validation regression tests.

Three endpoints exercise the true-positive and false-positive paths:

  /reflect?q=   — reflects input RAW into an HTML body            → vulnerable (TP)
  /safe?q=      — reflects input HTML-ENTITY-ENCODED into HTML    → benign  (must NOT alert)
  /api?q=       — echoes input RAW but served as application/json → benign  (must NOT alert)
  /textarea?q=  — reflects input RAW but inside <textarea>        → benign  (inert context)

Served via the stdlib http.server so the suite needs no Flask/httpx server deps.
"""
import html
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs


# "Hidden" endpoints with no inbound links — only content discovery (ffuf)
# finds them. All are members of payloads/ffuf_wordlist.COMMON_PATHS.
HIDDEN_PATHS = {"admin", "backup", ".env", "api/users", "config.json"}


def _fake_shell(cmd_value: str, allow_sleep: bool = False) -> str:
    """Emulate a vulnerable ``os.system("ping " + cmd_value)`` sink.

    A real shell CONSUMES the ``echo``/metacharacters and emits only the
    command output, which is exactly what lets a scanner tell execution from
    reflection. So we return the echo *argument* (not the echo command text).
    """
    out = ["PING: 3 packets transmitted"]
    for m in re.finditer(r"echo(?:\$\{IFS\}|\s+)([^\s;|&`)]+)", cmd_value):
        out.append(m.group(1))
    if allow_sleep and re.search(r"sleep(?:\$\{IFS\}|\s+|%20)\d+", cmd_value):
        time.sleep(3)
    return "\n".join(out)


class _Handler(BaseHTTPRequestHandler):
    # One-shot flag so the time-based /blind endpoint sleeps only once, keeping
    # the regression suite fast while still exercising the delay detector.
    _blind_fired = False
    # Request-state audit: set True if ANY request ever carried a Cookie header.
    _saw_cookie = False
    # Stateful object store for the workflow-BOLA endpoints.
    _objects = {}          # id -> {"owner": "A"|"B", "body": {...}}
    _next_id = 1

    @staticmethod
    def _identity(headers):
        auth = headers.get("Authorization", "")
        return {"Bearer tokenA": "A", "Bearer tokenB": "B"}.get(auth)

    def log_message(self, *args):  # silence per-request stderr logging
        pass

    def _audit_cookie(self):
        if self.headers.get("Cookie"):
            _Handler._saw_cookie = True

    def _send(self, body: str, content_type: str, status: int = 200):
        payload = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._audit_cookie()
        parsed = urlparse(self.path)
        q = parse_qs(parsed.query).get("q", [""])[0]
        path = parsed.path.rstrip("/") or "/"

        if path == "/reflect":
            # VULNERABLE: raw reflection into HTML text context.
            self._send(
                f"<html><body><h1>Results</h1><p>You searched for: {q}</p></body></html>",
                "text/html; charset=utf-8",
            )
        elif path == "/safe":
            # BENIGN: output is HTML-entity-encoded.
            self._send(
                f"<html><body><p>You searched for: {html.escape(q)}</p></body></html>",
                "text/html; charset=utf-8",
            )
        elif path == "/api":
            # BENIGN: raw echo, but JSON content-type (not browser-executable).
            self._send(
                '{"query": "%s", "results": []}' % q.replace('"', '\\"'),
                "application/json",
            )
        elif path == "/textarea":
            # BENIGN: raw reflection, but confined to an inert <textarea>.
            self._send(
                f"<html><body><textarea>{q}</textarea></body></html>",
                "text/html; charset=utf-8",
            )
        # ---- command-injection endpoints (parameter: cmd / host) ----
        elif path == "/exec":
            # VULNERABLE: cmd is passed to a shell; echo output comes back
            # WITHOUT the command wrapper (execution, not reflection).
            cmd = parse_qs(parsed.query).get("cmd", [""])[0]
            self._send(f"<pre>{_fake_shell(cmd)}</pre>", "text/html; charset=utf-8")
        elif path == "/blind":
            # VULNERABLE (blind): no command output is reflected, but an
            # injected sleep delays the response. One-shot to stay fast.
            cmd = parse_qs(parsed.query).get("cmd", [""])[0]
            allow = not _Handler._blind_fired and bool(
                re.search(r"sleep(?:\$\{IFS\}|\s+|%20)\d+", cmd)
            )
            if allow:
                _Handler._blind_fired = True
            _fake_shell(cmd, allow_sleep=allow)
            self._send("<html><body>request processed</body></html>", "text/html; charset=utf-8")
        elif path == "/reflect-cmd":
            # BENIGN: the cmd value is reflected verbatim but never executed
            # (e.g. shown in an error/log line). Must NOT be flagged.
            cmd = parse_qs(parsed.query).get("cmd", [""])[0]
            self._send(
                f"<html><body><p>Could not run: ping {cmd}</p></body></html>",
                "text/html; charset=utf-8",
            )
        elif path == "/ping-ok":
            # BENIGN: ignores input entirely, returns a fixed page.
            self._send("<html><body><p>Host is reachable.</p></body></html>",
                       "text/html; charset=utf-8")
        # ---- BOLA / two-identity authorization endpoints ----
        elif path == "/account/secret":
            # VULNERABLE: any authenticated identity reads the SAME private
            # object; unauthenticated is denied → cross-identity BOLA.
            auth = self.headers.get("Authorization", "")
            if auth in ("Bearer tokenA", "Bearer tokenB"):
                self._send('{"account":"A","balance":1000,"ssn":"111-22-3333"}',
                           "application/json")
            else:
                self._send('{"error":"unauthorized"}', "application/json", status=401)
        elif path == "/account/private":
            # SAFE: the object is owned by identity A; identity B is forbidden;
            # unauthenticated is denied → object-level authz enforced.
            auth = self.headers.get("Authorization", "")
            if auth == "Bearer tokenA":
                self._send('{"owner":"A","note":"A-only private data"}',
                           "application/json")
            elif auth == "Bearer tokenB":
                self._send('{"error":"forbidden"}', "application/json", status=403)
            else:
                self._send('{"error":"unauthorized"}', "application/json", status=401)
        # ---- workflow-BOLA object reads: /api/orders/<id> (vuln) & /api/safeorders/<id> (safe) ----
        elif re.match(r"^/api/(safe)?orders/\w+$", path):
            ident = self._identity(self.headers)
            oid = path.rstrip("/").split("/")[-1]
            obj = _Handler._objects.get(oid)
            if ident is None:
                self._send('{"error":"unauthorized"}', "application/json", status=401)
            elif obj is None:
                self._send('{"error":"not found"}', "application/json", status=404)
            elif path.startswith("/api/safeorders") and obj["owner"] != ident:
                # SAFE: only the owner may read.
                self._send('{"error":"forbidden"}', "application/json", status=403)
            else:
                # VULNERABLE (/api/orders): any authenticated identity may read.
                self._send(json.dumps({"id": oid, **obj["body"]}), "application/json")
        # ---- content-discovery: a few "hidden" routes with no inbound links ----
        elif path.lstrip("/") in HIDDEN_PATHS:
            self._send(f"<html><body>hidden resource: {path}</body></html>",
                       "text/html; charset=utf-8")
        else:
            # Unknown paths 404 (so ffuf's auto-calibration can tell hits apart).
            self._send("<html><body>Not Found</body></html>",
                       "text/html; charset=utf-8", status=404)

    # Mirror GET behaviour for POST so POST-based checks resolve too.
    def do_POST(self):
        self._audit_cookie()
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        path = urlparse(self.path).path.rstrip("/") or "/"

        # Workflow-BOLA object creation: /api/orders or /api/safeorders.
        if path in ("/api/orders", "/api/safeorders"):
            ident = self._identity(self.headers)
            if ident is None:
                self._send('{"error":"unauthorized"}', "application/json", status=401)
                return
            try:
                body = json.loads(raw) if raw else {}
            except Exception:
                body = {}
            oid = str(_Handler._next_id)
            _Handler._next_id += 1
            _Handler._objects[oid] = {"owner": ident, "body": body}
            self._send(json.dumps({"id": oid, **body}), "application/json", status=201)
            return

        q = parse_qs(raw).get("q", [""])[0]
        if path == "/reflect":
            self._send(f"<html><body><p>{q}</p></body></html>", "text/html; charset=utf-8")
        elif path == "/safe":
            self._send(f"<html><body><p>{html.escape(q)}</p></body></html>", "text/html; charset=utf-8")
        else:
            self._send("<html><body>ok</body></html>", "text/html; charset=utf-8")

    def do_DELETE(self):
        self._audit_cookie()
        path = urlparse(self.path).path.rstrip("/") or "/"
        if re.match(r"^/api/(safe)?orders/\w+$", path):
            ident = self._identity(self.headers)
            oid = path.split("/")[-1]
            obj = _Handler._objects.get(oid)
            if ident is None:
                self._send('{"error":"unauthorized"}', "application/json", status=401)
            elif obj is None:
                self._send('{"error":"not found"}', "application/json", status=404)
            elif obj["owner"] != ident:
                self._send('{"error":"forbidden"}', "application/json", status=403)
            else:
                del _Handler._objects[oid]
                self._send("", "application/json", status=204)
        else:
            self._send('{"error":"not found"}', "application/json", status=404)


def start_mock_server():
    """Start the mock app on an ephemeral port in a daemon thread.

    Returns (base_url, httpd). Call httpd.shutdown() when done.
    """
    _Handler._blind_fired = False  # reset one-shot state per server
    _Handler._saw_cookie = False   # reset request-state audit
    _Handler._objects = {}         # reset workflow object store
    _Handler._next_id = 1
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{port}", httpd


def saw_cookie() -> bool:
    """Request-state audit: did the server receive a Cookie header on any request?"""
    return _Handler._saw_cookie
