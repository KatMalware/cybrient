"""Hardened HTTP client — enforces the authorization scope at the network
boundary, on EVERY request including each redirect hop.

Industry-grade pentest tooling must not let a target's redirect (or DNS
rebinding) walk the scanner off-scope or into cloud metadata. ``httpx``
re-dispatches each redirect through the transport, so a scope-guarding
*transport* validates every hop automatically — closing the gap where
``ScopeManager.is_allowed()`` only checked the initial URL while tools ran with
``follow_redirects=True``.

Drop-in for ``httpx.AsyncClient``:

    from core.safe_http import make_client
    async with make_client(scope, timeout=8) as client:
        r = await client.get(url)     # off-scope / metadata hops → synthetic 403

A blocked hop returns a real ``httpx.Response`` (HTTP 403, header
``x-cybrient-scope: blocked``) rather than raising, so existing tools treat it
as an ordinary "nope" and keep going — no tool rewrites required.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from urllib.parse import urlparse

import httpx

# Cloud-metadata / link-local endpoints — blocked unless the EXACT IP literal was
# explicitly allowlisted. 169.254.0.0/16 is covered by `is_link_local`; the set
# adds providers that live outside that range (Alibaba, etc.).
_METADATA_IPS = {
    "169.254.169.254",   # AWS / GCP / Azure / DigitalOcean / OpenStack
    "fd00:ec2::254",     # AWS IMDS over IPv6
    "100.100.100.200",   # Alibaba Cloud
}


class ScopeViolation(Exception):
    """Raised by in_scope() callers that prefer an exception to a 403 response."""


def in_scope(scope, url: str) -> bool:
    """Pure host-allowlist check (no counters / no side effects), safe to call on
    every redirect hop. Mirrors ScopeManager's allowlist+deny logic."""
    if scope is None:
        return True
    try:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        host = (parsed.hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    allowed = {h.lower() for h in getattr(scope, "allowed_hosts", set()) or set()}
    if allowed and host not in allowed:
        return False
    if host in {h.lower() for h in getattr(scope, "deny_hosts", set()) or set()}:
        return False
    return True


def _ip_blocked(ip_str: str, block_private: bool) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip_str in _METADATA_IPS or ip.is_link_local:
        return True
    if block_private and (ip.is_private or ip.is_loopback or ip.is_reserved
                          or ip.is_multicast):
        return True
    return False


def _ips_blocked(ips, block_private: bool, allowlisted: bool) -> bool:
    for ip in ips:
        try:
            if ip in _METADATA_IPS or ipaddress.ip_address(ip).is_link_local:
                return True  # metadata/link-local blocked even if allowlisted
        except ValueError:
            continue
        if _ip_blocked(ip, block_private and not allowlisted):
            return True
    return False


def host_is_blocked(host: str, *, block_private: bool = False,
                    allowlisted: bool = False, resolve: bool = False) -> bool:
    """True if ``host`` points at a metadata/link-local address (ALWAYS blocked),
    or — when ``block_private`` — a private/loopback address.

    IP literals are checked directly (no DNS). Hostnames are resolved ONLY when
    ``resolve=True`` (opt-in strict mode): a blocking ``getaddrinfo`` must never
    sit on the async request path, so the transport does hostname resolution
    off-thread + cached instead (see ScopeGuardTransport._resolved_block). With
    ``resolve=False`` a hostname is not blocked here — the scope allowlist is the
    authorization boundary for hostnames."""
    if not host:
        return True
    try:
        ipaddress.ip_address(host)
        if host in _METADATA_IPS:
            return True
        return _ip_blocked(host, block_private and not allowlisted)
    except ValueError:
        pass
    if not resolve:
        return False
    try:
        ips = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except Exception:
        return False  # fail-open on resolution errors; allowlist still applies
    return _ips_blocked(ips, block_private, allowlisted)


class ScopeGuardTransport(httpx.AsyncBaseTransport):
    """Wraps a real transport; validates scope + destination IP on every request.
    Because httpx routes each redirect hop through here, redirects are checked
    automatically."""

    def __init__(self, scope, inner: httpx.AsyncBaseTransport | None = None,
                 block_private: bool = False):
        self._scope = scope
        self._inner = inner if inner is not None else httpx.AsyncHTTPTransport(verify=False)
        self._block_private = block_private

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        host = request.url.host

        # 1. Governor: kill switch / deadline / request budget / global rate.
        gov = await self._govern()
        if gov:
            return self._blocked(request, url, gov, status=429, header="governor")

        # 2. Scope + destination-IP boundary. IP-literal metadata/private is
        # checked with no DNS; hostname rebind-resolution happens off-thread
        # (strict mode only) so it never blocks the event loop.
        reason = None
        if not in_scope(self._scope, url):
            reason = "out-of-scope host (redirect/rebind blocked)"
        elif host_is_blocked(host, block_private=self._block_private,
                             allowlisted=True, resolve=False):
            reason = "internal / cloud-metadata address blocked"
        elif self._block_private and host and await self._resolved_block(host):
            reason = "internal / cloud-metadata address blocked (resolved)"
        if reason:
            return self._blocked(request, url, reason, status=403, header="blocked")

        return await self._inner.handle_async_request(request)

    async def _resolved_block(self, host: str) -> bool:
        """Strict-mode hostname rebind check: resolve off-thread (so the event
        loop is never blocked) and cache the verdict per host on the scope."""
        try:
            ipaddress.ip_address(host)
            return False  # literal already handled by host_is_blocked()
        except ValueError:
            pass
        cache = getattr(self._scope, "_dns_block_cache", None)
        if cache is None:
            cache = {}
            try:
                self._scope._dns_block_cache = cache
            except Exception:
                pass
        if host in cache:
            return cache[host]
        try:
            loop = asyncio.get_event_loop()
            infos = await loop.run_in_executor(None, socket.getaddrinfo, host, None)
            ips = {i[4][0] for i in infos}
        except Exception:
            ips = set()
        verdict = _ips_blocked(ips, self._block_private, allowlisted=True)
        cache[host] = verdict
        return verdict

    # -- governor ----------------------------------------------------------
    async def _govern(self):
        """Enforce the shared kill-switch / deadline / budget / rate limit that
        live on ``scope``. Returns a block reason, or None to proceed."""
        s = self._scope
        if s is None:
            return None
        if getattr(s, "aborted", False):
            return f"scan aborted ({getattr(s, '_kill_reason', '') or 'kill switch'})"
        dl = getattr(s, "deadline_ts", None)
        if dl is not None and time.monotonic() > dl:
            self._abort(s, "deadline exceeded")
            return "deadline exceeded"

        lock = getattr(s, "_gov_lock", None)
        if lock is None:
            lock = asyncio.Lock()
            try:
                s._gov_lock = lock
            except Exception:
                pass
        async with lock:
            budget = getattr(s, "request_budget", None)
            if budget is not None and getattr(s, "_net_count", 0) >= budget:
                self._abort(s, "request budget exhausted")
                return "request budget exhausted"
            try:
                s._net_count = getattr(s, "_net_count", 0) + 1
            except Exception:
                pass
            # Global rate limit: space successive requests by min_interval,
            # holding the lock so the whole scan is throttled, not per-client.
            interval = getattr(s, "min_interval", 0) or 0
            if interval > 0:
                now = time.monotonic()
                wait = getattr(s, "_net_throttle_ts", 0.0) + interval - now
                if wait > 0:
                    await asyncio.sleep(wait)
                try:
                    s._net_throttle_ts = time.monotonic()
                except Exception:
                    pass
        return None

    @staticmethod
    def _abort(scope, reason):
        try:
            scope.aborted = True
            if not getattr(scope, "_kill_reason", ""):
                scope._kill_reason = reason
        except Exception:
            pass

    def _count_blocked(self):
        try:
            self._scope._net_blocked = getattr(self._scope, "_net_blocked", 0) + 1
        except Exception:
            pass

    def _blocked(self, request, url, reason, *, status, header):
        self._count_blocked()
        return httpx.Response(
            status,
            headers={"x-cybrient-scope": header},
            json={"blocked": True, "reason": reason, "url": url},
            request=request,
        )

    async def aclose(self) -> None:
        try:
            await self._inner.aclose()
        except Exception:
            pass


def make_client(scope, *, timeout: float = 15.0, follow_redirects: bool = True,
                headers: dict | None = None, block_private: bool = False,
                inner: httpx.AsyncBaseTransport | None = None,
                **kwargs) -> httpx.AsyncClient:
    """An ``httpx.AsyncClient`` whose every request+redirect is scope-guarded.

    Drop-in replacement for ``httpx.AsyncClient(...)`` in a tool: pass the same
    kwargs plus ``scope`` as the first argument. ``inner`` lets tests inject a
    MockTransport as the wrapped transport. Extra kwargs pass through.

    NOTE: ``verify`` cannot be given to an AsyncClient that already has a custom
    transport, so it is applied to the wrapped transport instead (default False,
    matching the tools' existing TLS-lenient pentest behaviour).
    """
    verify = kwargs.pop("verify", False)
    if inner is None:
        inner = httpx.AsyncHTTPTransport(verify=verify)
    transport = ScopeGuardTransport(scope, inner=inner, block_private=block_private)
    return httpx.AsyncClient(transport=transport, timeout=timeout,
                             follow_redirects=follow_redirects,
                             headers=headers or {}, **kwargs)
