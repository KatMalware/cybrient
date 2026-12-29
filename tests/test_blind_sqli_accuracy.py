"""Regression: blind-SQLi / SQLi accuracy hardening.

Covers the false-positive and false-negative fixes:

  blind_sqli boolean  — a dynamic page (natural length variance) must NOT flag;
                        a TRUE=baseline / FALSE=diverges differential that
                        REPEATS must flag as validated.
  blind_sqli time     — a one-off slow response (jitter) must NOT validate;
                        a delay that repeats must validate.
  sqli auth bypass    — error JSON containing the word "token" must NOT flag;
                        a real token VALUE must flag (and be extracted).

Run: PYTHONPATH=. python -m pytest tests/test_blind_sqli_accuracy.py
"""
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import pytest

from scope.manager import ScopeManager
from tools.blind_sqli import BlindSQLiTool
from tools.sqli import SQLiTool


class _Handler(BaseHTTPRequestHandler):
    _nonce = 0
    _slow_once_fired = False

    def log_message(self, *args):
        pass

    def _send(self, body, status=200, ctype="text/html"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        q = parse_qs(parsed.query).get("id", [""])[0]
        path = parsed.path.rstrip("/") or "/"

        if path == "/dynamic":
            # SAFE but DYNAMIC: length changes on every request (nonce).
            _Handler._nonce += 1
            pad = "x" * (100 + (_Handler._nonce % 7) * 13)
            self._send(f"<html><body>{pad}<i>{_Handler._nonce}</i></body></html>")

        elif path == "/bool-vuln":
            # VULNERABLE boolean: FALSE condition returns a short page,
            # TRUE and baseline return the same long page. Reproducible.
            if re.search(r"AND\s+'?1'?='?2", q):
                self._send("<html><body>none</body></html>")
            else:
                self._send("<html><body>" + "row " * 40 + "</body></html>")

        elif path == "/jitter":
            # SAFE but SLOW ONCE: first request crawls, the rest are fast.
            if not _Handler._slow_once_fired:
                _Handler._slow_once_fired = True
                time.sleep(2.8)
            self._send("<html><body>ok</body></html>")

        elif path == "/time-vuln":
            # VULNERABLE time-based: every SLEEP payload sleeps, repeatably.
            if "SLEEP(3)" in q.upper():
                time.sleep(2.8)
            self._send("<html><body>ok</body></html>")

        else:
            self._send("<html><body>not found</body></html>", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode() if length else ""
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path in ("/login", "/login-err"):
            # The tool sends JSON first for /login endpoints, form-encoded
            # as fallback — accept both.
            q = ""
            try:
                import json as _json
                body = _json.loads(raw)
                q = str(body.get("username", ""))
            except Exception:
                q = parse_qs(raw).get("username", [""])[0]
            if path == "/login-err":
                # SAFE: error JSON that happens to contain the word "token"
                # (e.g. a CSRF-token mismatch). Must NOT be read as a bypass.
                self._send('{"error": "invalid token supplied"}',
                           ctype="application/json")
            elif "'" in q:
                # VULNERABLE: a SQL meta-char in the username logs us in.
                # Error-shaped markers absent, real token VALUE present.
                self._send('{"authentication": {"token": "eyJhbGciOiJIUzI1NiJ9.test"}}',
                           ctype="application/json")
            else:
                self._send('{"error": "invalid credentials"}',
                           ctype="application/json")
        else:
            self._send("<html><body>ok</body></html>")


def _start():
    _Handler._nonce = 0
    _Handler._slow_once_fired = False
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{httpd.server_address[1]}", httpd


@pytest.mark.asyncio
async def test_boolean_dynamic_page_not_flagged():
    base, httpd = _start()
    try:
        tool = BlindSQLiTool(ScopeManager(["127.0.0.1"]))
        res = await tool.execute(url=f"{base}/dynamic?id=1", parameter="id")
        assert res["validated"] is False, res
        assert not any(t.get("confirmed") for t in res["boolean_tests"])
    finally:
        httpd.shutdown()


@pytest.mark.asyncio
async def test_boolean_reproduced_differential_validated():
    base, httpd = _start()
    try:
        tool = BlindSQLiTool(ScopeManager(["127.0.0.1"]))
        res = await tool.execute(url=f"{base}/bool-vuln?id=1", parameter="id")
        assert res["validated"] is True, res
        assert res["technique"] == "boolean_based"
        assert any(t.get("confirmed") for t in res["boolean_tests"])
    finally:
        httpd.shutdown()


@pytest.mark.asyncio
async def test_time_jitter_not_validated():
    base, httpd = _start()
    try:
        tool = BlindSQLiTool(ScopeManager(["127.0.0.1"]))
        res = await tool.execute(url=f"{base}/jitter?id=1", parameter="id")
        assert res["validated"] is False, res
        assert not any(t.get("confirmed") for t in res["time_tests"])
    finally:
        httpd.shutdown()


@pytest.mark.asyncio
async def test_time_repeating_delay_validated():
    base, httpd = _start()
    try:
        tool = BlindSQLiTool(ScopeManager(["127.0.0.1"]))
        res = await tool.execute(url=f"{base}/time-vuln?id=1", parameter="id")
        assert res["validated"] is True, res
        assert res["technique"] == "time_based"
        assert any(t.get("confirmed") for t in res["time_tests"])
    finally:
        httpd.shutdown()


@pytest.mark.asyncio
async def test_auth_bypass_error_json_not_flagged():
    base, httpd = _start()
    try:
        tool = SQLiTool(ScopeManager(["127.0.0.1"]))
        res = await tool.execute(
            url=f"{base}/login-err", parameter="username",
            method="POST", form_data={"username": "admin", "password": "x"},
        )
        assert res.get("database_type") != "Auth_Bypass", res
        assert not res.get("auth_token"), res
    finally:
        httpd.shutdown()


@pytest.mark.asyncio
async def test_auth_bypass_real_token_flagged():
    base, httpd = _start()
    try:
        tool = SQLiTool(ScopeManager(["127.0.0.1"]))
        res = await tool.execute(
            url=f"{base}/login", parameter="username",
            method="POST", form_data={"username": "admin", "password": "x"},
        )
        # The mock returns a real token when the payload contains a quote.
        assert res.get("database_type") == "Auth_Bypass", res
        assert res.get("auth_token", "").startswith("eyJ")
    finally:
        httpd.shutdown()
