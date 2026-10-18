"""OAST client — mints tokens, builds callback payloads, correlates hits.

Bind it to an in-process :class:`OASTServer` (local labs / benchmark) or to a
remote collaborator's ``base_url`` (polls over the ``/_oast/poll`` endpoint).
Tools inject ``payload_url(token)`` (or ``payload_host(token)``) and then call
``await wait_confirmed(token)`` — a recorded interaction proves the blind vuln.
"""
from __future__ import annotations

import asyncio
import secrets
from urllib.parse import urlparse


class OASTClient:
    def __init__(self, server=None, base_url: str = None,
                 poll_tries: int = 6, poll_delay: float = 0.25):
        self._server = server
        self._base = (base_url or (server.base_url if server else "")).rstrip("/")
        self.poll_tries = poll_tries
        self.poll_delay = poll_delay

    @property
    def base_url(self) -> str:
        return self._base

    @property
    def available(self) -> bool:
        return bool(self._server is not None or self._base)

    def new_token(self) -> str:
        return "cyb" + secrets.token_hex(6)

    def payload_url(self, token: str) -> str:
        """Path-style callback: http://<collab>/<token> (no custom DNS needed)."""
        return f"{self._base}/{token}"

    def payload_host(self, token: str) -> str:
        """DNS-subdomain-style callback host: <token>.<collab-host>."""
        host = urlparse(self._base).hostname or "oast.local"
        return f"{token}.{host}"

    def interactions(self, token: str) -> list:
        if self._server is not None:
            return self._server.interactions(token)
        if not self._base:
            return []
        try:
            import httpx
            r = httpx.get(f"{self._base}/_oast/poll", params={"token": token}, timeout=5)
            return r.json().get("interactions", []) if r.status_code == 200 else []
        except Exception:
            return []

    def confirmed(self, token: str) -> bool:
        return len(self.interactions(token)) > 0

    async def wait_confirmed(self, token: str) -> bool:
        """Poll a few times (callbacks can lag the injecting request)."""
        for _ in range(max(1, self.poll_tries)):
            if self.confirmed(token):
                return True
            await asyncio.sleep(self.poll_delay)
        return self.confirmed(token)


def from_env(env=None):
    """Build an OASTClient from CYBRIENT_OAST_URL, or None if unset."""
    import os
    env = env if env is not None else os.environ
    url = (env.get("CYBRIENT_OAST_URL", "") or "").strip()
    return OASTClient(base_url=url) if url else None
