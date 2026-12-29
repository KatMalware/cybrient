"""Catch-all / soft-404 baseline detection.

Many modern sites — SPAs on Vercel/Netlify, Next.js, anything with a client-side
router — serve the SAME ``index.html`` with HTTP 200 for EVERY path, including
paths that don't exist. That behaviour quietly breaks any detector that keys off
"the path returned 200, therefore it exists / is vulnerable": IDOR path probes,
business-logic probes, known-CVE surface signatures and content discovery all
fire on nonexistent endpoints.

This module fingerprints the catch-all behaviour ONCE, by requesting a few
random, almost-certainly-nonexistent paths. If they come back as the same
200-ish response, the target is a catch-all and every tool can ask
``scope.catchall.matches(status, body, content_type)`` to suppress a finding
that is really just the generic page.

Design notes:
    * Fully offline, best-effort. If probing fails the baseline is simply
      inactive (``active == False``) and nothing is ever suppressed, so behaviour
      is unchanged on normal targets.
    * The result is cached on the shared ``ScopeManager`` as ``scope.catchall``
      so every tool in a scan reuses the same fingerprint. ``ensure()`` is
      concurrency-safe (an ``asyncio.Lock`` on the scope) so parallel tools don't
      each re-probe.
    * No project imports — safe to import from any tool without circular-import
      risk.
"""
from __future__ import annotations

import asyncio
import hashlib
import random
import string
from urllib.parse import urlparse

from core.safe_http import make_client


def _rand(n: int = 16) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _norm_ctype(ct: str) -> str:
    return (ct or "").split(";")[0].strip().lower()


def _body_hash(text: str) -> str:
    return hashlib.sha1((text or "").encode("utf-8", "replace")).hexdigest()


class _Sig:
    """One observed catch-all response signature."""
    __slots__ = ("status", "ctype", "length", "hash")

    def __init__(self, status: int, ctype: str, length: int, h: str):
        self.status = status
        self.ctype = ctype
        self.length = length
        self.hash = h


class CatchAllBaseline:
    """Fingerprint of a target's catch-all / soft-404 behaviour."""

    def __init__(self):
        self.active = False            # True once a catch-all is confirmed
        self.signatures: list[_Sig] = []
        self.probed = False            # True once build()/ensure() has run

    # -- matching -----------------------------------------------------------
    def _len_tol(self, sig: _Sig) -> int:
        # Tolerate tiny per-path differences (e.g. the requested path echoed
        # into the HTML) without matching genuinely different pages.
        return max(96, int(sig.length * 0.05))

    def matches(self, status: int, body: str, content_type: str = "") -> bool:
        """True if (status, body, content_type) looks like the catch-all page."""
        if not self.active or not self.signatures:
            return False
        ctype = _norm_ctype(content_type)
        length = len(body or "")
        h = _body_hash(body)
        for s in self.signatures:
            if status != s.status or ctype != s.ctype:
                continue
            if h == s.hash or abs(length - s.length) <= self._len_tol(s):
                return True
        return False

    def matches_meta(self, status: int, length) -> bool:
        """Body-less variant for tools (e.g. ffuf) that only know status+length."""
        if not self.active or length is None:
            return False
        try:
            length = int(length)
        except (TypeError, ValueError):
            return False
        for s in self.signatures:
            if status == s.status and abs(length - s.length) <= self._len_tol(s):
                return True
        return False

    def describe(self) -> str:
        if not self.active:
            return "no catch-all detected"
        s = self.signatures[0]
        return f"catch-all active (HTTP {s.status} {s.ctype or '?'} ~{s.length}B)"


async def _probe(client, url):
    try:
        r = await client.get(url)
    except Exception:
        return None
    return _Sig(r.status_code,
                _norm_ctype(r.headers.get("content-type", "")),
                len(r.text or ""),
                _body_hash(r.text))


async def build(client, base_url: str, is_allowed=None, probes: int = 3) -> CatchAllBaseline:
    """Probe random nonexistent paths; if >=2 return the same 200-ish response,
    record it as the catch-all signature."""
    bl = CatchAllBaseline()
    bl.probed = True
    parsed = urlparse(base_url if "://" in base_url else f"https://{base_url}")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    candidates = [
        f"{origin}/{_rand()}",
        f"{origin}/{_rand()}/{_rand()}",
        f"{origin}/api/{_rand()}",
        f"{origin}/{_rand()}.html",
    ][:max(2, probes) + 1]

    sigs = []
    for u in candidates:
        if is_allowed is not None:
            try:
                if not is_allowed(u):
                    continue
            except Exception:
                pass
        s = await _probe(client, u)
        if s is not None:
            sigs.append(s)

    if len(sigs) < 2:
        return bl

    # A catch-all yields a dominant group of identical responses.
    groups: dict = {}
    for s in sigs:
        groups.setdefault((s.status, s.ctype, s.hash), []).append(s)
    for (status, _ctype, _h), members in groups.items():
        if len(members) >= 2 and status < 400:
            bl.active = True
            bl.signatures.append(members[0])

    # Fallback: same status+ctype and near-identical length (path echoed into
    # the body makes hashes differ slightly) still means a soft-404 catch-all.
    if not bl.active:
        by_sc: dict = {}
        for s in sigs:
            by_sc.setdefault((s.status, s.ctype), []).append(s)
        for (status, _ctype), members in by_sc.items():
            if status == 200 and len(members) >= 2:
                lengths = [m.length for m in members]
                if max(lengths) - min(lengths) <= max(128, int(max(lengths) * 0.1)):
                    bl.active = True
                    bl.signatures.extend(members)
    return bl


async def ensure(scope, base_url: str, headers=None):
    """Build the baseline once and cache it on the shared ``scope`` object.

    Safe to call from multiple tools (concurrently); subsequent calls return the
    cached fingerprint. Returns the ``CatchAllBaseline`` (possibly inactive).
    """
    if scope is None:
        return None
    existing = getattr(scope, "catchall", None)
    if existing is not None and getattr(existing, "probed", False):
        return existing

    lock = getattr(scope, "_catchall_lock", None)
    if lock is None:
        lock = asyncio.Lock()
        try:
            scope._catchall_lock = lock
        except Exception:
            pass

    async with lock:
        existing = getattr(scope, "catchall", None)
        if existing is not None and getattr(existing, "probed", False):
            return existing
        is_allowed = getattr(scope, "is_allowed", None)
        try:
            async with make_client(scope, timeout=8, follow_redirects=True,
                                         verify=False, headers=headers or {}) as client:
                bl = await build(client, base_url, is_allowed=is_allowed)
        except Exception:
            bl = CatchAllBaseline()
            bl.probed = True
        try:
            scope.catchall = bl
        except Exception:
            pass
        return bl
