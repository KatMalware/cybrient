"""Scope manager with industry safety guardrails.

Every tool calls ``scope.is_allowed(url)`` before issuing a request, so this is
the single chokepoint for safety controls: host allow/deny lists, a hard request
budget, destructive-path blocking (safe mode), and an optional request counter.
All new controls default to OFF, so existing behaviour is unchanged unless the
caller opts in.
"""
import time
from urllib.parse import urlparse


# Paths that typically mutate/destroy state — blocked when safe_mode is on.
DEFAULT_DESTRUCTIVE = [
    "/logout", "/signout", "/delete", "/remove", "/drop", "/destroy",
    "/shutdown", "/reset", "/wipe", "/purge", "/deactivate",
    "/admin/delete", "/account/delete", "/api/delete",
]


class ScopeManager:
    def __init__(self, allowed_hosts, cookie=None, deny_hosts=None,
                 deny_paths=None, max_requests=None, safe_mode=False,
                 min_interval=0.0, evasion=False, scan_mode="standard",
                 request_budget=None, max_duration=None):
        self.allowed_hosts = set(allowed_hosts)
        self.cookie = cookie
        # Drives payload breadth in payloads/payload_db.augment():
        # quick=minimal, standard=curated static, deep=full DB corpus.
        self.scan_mode = scan_mode
        # When True, injection tools expand each payload into WAF-bypass
        # variants (see payloads/mutators.py).
        self.evasion = evasion
        # Populated by the `waf` tool once a protective control is found:
        #   waf            -> vendor name (str) or None
        #   bypass_headers -> headers that were observed to get past the control
        # build_headers() merges bypass_headers so every tool benefits, and
        # evasion.send_adaptive tries them first.
        self.waf = None
        self.bypass_headers = {}
        self.deny_hosts = set(h.lower() for h in (deny_hosts or []))
        self.deny_paths = list(deny_paths or [])
        self.max_requests = max_requests          # hard cap on approvals (None = unlimited)
        self.safe_mode = safe_mode                # block destructive paths
        self.min_interval = min_interval          # seconds; enforced via throttle()

        # www. normalisation (unchanged behaviour)
        extra = set()
        for host in list(self.allowed_hosts):
            if host.startswith("www."):
                extra.add(host[4:])
            else:
                extra.add(f"www.{host}")
        self.allowed_hosts.update(extra)

        self._request_count = 0
        self._blocked_count = 0
        self._last_request_ts = 0.0

        # ---- network-boundary governor (enforced by core.safe_http) ----
        # Shared across every per-tool client so the whole scan obeys one
        # budget / rate / deadline / kill-switch. All default to OFF.
        #   request_budget  hard cap on ACTUAL network requests (incl. redirects)
        #   deadline_ts     monotonic wall-clock deadline (from max_duration)
        #   aborted         kill switch — once set, every further request is refused
        self.request_budget = request_budget
        # OAST collaborator client for out-of-band blind-vuln confirmation
        # (set by the CLI from --oast-url / CYBRIENT_OAST_URL). None = disabled.
        self.oast = None
        self.deadline_ts = (time.monotonic() + max_duration) if max_duration else None
        self.aborted = False
        self._kill_reason = ""
        self._net_count = 0           # actual HTTP requests sent (governor-counted)
        self._net_blocked = 0         # requests refused by the governor
        self._net_throttle_ts = 0.0   # shared throttle clock (global rate limit)
        self._gov_lock = None         # lazy asyncio.Lock (async-safe counting)

        # Catch-all / soft-404 fingerprint, populated once by recon.baseline.
        # Lets every tool suppress findings that are really just a SPA's generic
        # index.html served with HTTP 200 for a nonexistent path. None until
        # probed; see recon/baseline.py.
        self.catchall = None
        self._catchall_lock = None

        # Full API URLs discovered during recon (SPA JS routes resolved onto
        # in-scope hosts). The info_disclosure tool probes these for
        # unauthenticated sensitive-data exposure. Populated by recon.crawler.
        self.discovered_api_urls = []

    # ------------------------------------------------------------------
    def is_allowed(self, url: str) -> bool:
        try:
            if not url:
                return False
            url_to_parse = url if "://" in url else f"https://{url}"
            parsed = urlparse(url_to_parse)
            if parsed.scheme not in ("http", "https"):
                return False
            hostname = (parsed.hostname or "").lower()
            if not hostname:
                return False
            if hostname not in {h.lower() for h in self.allowed_hosts}:
                return False
            # ---- guardrails ----
            if hostname in self.deny_hosts:
                self._blocked_count += 1
                return False
            path = (parsed.path or "").lower()
            if any(dp.lower() in path for dp in self.deny_paths):
                self._blocked_count += 1
                return False
            if self.safe_mode and any(d in path for d in DEFAULT_DESTRUCTIVE):
                self._blocked_count += 1
                return False
            if self.max_requests is not None and self._request_count >= self.max_requests:
                self._blocked_count += 1
                return False
            self._request_count += 1
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------
    async def throttle(self):
        """Opt-in async rate limiter. Call before issuing a request to enforce
        ``min_interval`` seconds between requests. No-op when min_interval<=0."""
        if self.min_interval <= 0:
            return
        import asyncio
        now = time.monotonic()
        wait = self._last_request_ts + self.min_interval - now
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_request_ts = time.monotonic()

    def stats(self) -> dict:
        return {
            "approved_requests": self._request_count,
            "blocked_requests": self._blocked_count,
            "max_requests": self.max_requests,
            "safe_mode": self.safe_mode,
            "deny_hosts": sorted(self.deny_hosts),
            "deny_paths": self.deny_paths,
        }

    # ------------------------------------------------------------------
    # Network-boundary governor — kill switch + status (enforcement lives
    # in core.safe_http.ScopeGuardTransport, which reads/writes these fields).
    # ------------------------------------------------------------------
    def kill(self, reason: str = "kill switch"):
        """Trip the kill switch: every subsequent network request is refused so
        the scan winds down gracefully (in-flight tools finish, no new traffic)."""
        self.aborted = True
        if not self._kill_reason:
            self._kill_reason = reason

    def governor_status(self) -> dict:
        remaining = None
        if self.deadline_ts is not None:
            remaining = max(0.0, round(self.deadline_ts - time.monotonic(), 1))
        return {
            "request_budget": self.request_budget,
            "requests_sent": self._net_count,
            "requests_blocked_by_governor": self._net_blocked,
            "seconds_remaining": remaining,
            "aborted": self.aborted,
            "kill_reason": self._kill_reason or None,
        }
