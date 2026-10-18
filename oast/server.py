"""OAST interaction server — records every inbound request keyed by its token.

The token is the first path segment (``/<token>``) or the leftmost Host label
(``<token>.collab.example``), so both path- and DNS-subdomain-style callbacks
correlate. A ``/_oast/poll?token=`` control endpoint lets a remote scanner poll
over HTTP; in-process callers use ``interactions(token)`` directly. Thread-safe
(served on a threading HTTP server).
"""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs


def _token_from(path: str, host: str) -> str:
    seg = urlparse(path).path.strip("/").split("/")[0] if path else ""
    if seg:
        return seg
    label = (host or "").split(":")[0].split(".")[0]
    return label or ""


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _handle(self):
        p = urlparse(self.path)
        if p.path.startswith("/_oast/"):
            return self._control(p)
        token = _token_from(self.path, self.headers.get("Host", ""))
        self.server.record(token, {
            "token": token,
            "method": self.command,
            "path": self.path,
            "host": self.headers.get("Host", ""),
            "user_agent": self.headers.get("User-Agent", ""),
            "source_ip": self.client_address[0] if self.client_address else "",
            "ts": time.time(),
        })
        self._reply(200, b"ok", "text/plain")

    def _control(self, p):
        if p.path == "/_oast/poll":
            token = (parse_qs(p.query).get("token", [""])[0])
            payload = json.dumps({
                "token": token,
                "interactions": self.server.interactions(token),
            }).encode()
            return self._reply(200, payload, "application/json")
        return self._reply(200, b'{"ok":true}', "application/json")

    def _reply(self, status, body, ctype):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = _handle


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr):
        super().__init__(addr, _Handler)
        self._reg: dict = {}
        self._lock = threading.Lock()

    def record(self, token, item):
        if not token:
            return
        with self._lock:
            self._reg.setdefault(token, []).append(item)

    def interactions(self, token):
        with self._lock:
            return list(self._reg.get(token, []))


class OASTServer:
    """A running OAST collaborator. Use as a context manager, or start()/stop()."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self._srv = _Server((host, port))
        self._thread = None

    @property
    def host(self) -> str:
        return self._srv.server_address[0]

    @property
    def port(self) -> int:
        return self._srv.server_address[1]

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "OASTServer":
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        try:
            self._srv.shutdown()
            self._srv.server_close()
        except Exception:
            pass

    def interactions(self, token):
        return self._srv.interactions(token)

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()
