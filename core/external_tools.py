"""Scope + governor enforcement at the EXTERNAL-TOOL (subprocess) boundary.

Subprocess scanners (sqlmap, ssrfmap, nuclei, nikto, …) make their own network
requests that do NOT pass through ``core.safe_http``, so the allowlist, the
cloud-metadata block, and the safety governor (budget / rate / deadline / kill
switch) cannot be enforced per request. This module enforces them at the point
of invocation instead:

  * ``ensure_external_allowed(scope, url, tool)`` — call BEFORE spawning. Refuses
    to launch against an off-scope or internal/metadata target, or once the scan
    is aborted / past its deadline / over its request budget. Counts the launch
    as one unit against the budget.
  * ``rate_args(scope, tool)`` — translates the global rate limit
    (``scope.min_interval`` seconds/request) into that tool's own throttle flag.

Honest residual: once a permitted external tool is running against an in-scope
target, redirects/pivots it makes internally are beyond our control — we gate
the entry point, throttle, and timeout, not every hop the tool makes. That
limitation is documented in docs/INDUSTRY_READINESS.md.
"""
from __future__ import annotations

import time
from urllib.parse import urlparse

from core.safe_http import in_scope, host_is_blocked


def ensure_external_allowed(scope, url: str, tool: str = "external"):
    """Return (ok: bool, reason: str). Gate an external-tool launch against url."""
    if scope is None:
        return True, ""
    if getattr(scope, "aborted", False):
        return False, f"scan aborted ({getattr(scope, '_kill_reason', '') or 'kill switch'})"
    dl = getattr(scope, "deadline_ts", None)
    if dl is not None and time.monotonic() > dl:
        return False, "past scan deadline"
    budget = getattr(scope, "request_budget", None)
    if budget is not None and getattr(scope, "_net_count", 0) >= budget:
        return False, "request budget exhausted"
    if not in_scope(scope, url):
        return False, "target host not in authorized scope"
    host = ""
    try:
        host = urlparse(url if "://" in url else f"https://{url}").hostname or ""
    except Exception:
        pass
    if host_is_blocked(host, block_private=getattr(scope, "block_private_ext", False),
                       allowlisted=True):
        return False, "internal / cloud-metadata target blocked"
    # One external run = one unit against the shared budget (we cannot count the
    # tool's individual requests, so charge the launch).
    try:
        scope._net_count = getattr(scope, "_net_count", 0) + 1
    except Exception:
        pass
    return True, ""


def rate_args(scope, tool: str) -> list:
    """Translate scope.min_interval (seconds/request) into the tool's own flag."""
    iv = getattr(scope, "min_interval", 0) or 0
    if iv <= 0:
        return []
    rps = max(1, int(round(1.0 / iv)))
    secs = max(1, int(round(iv)))
    t = (tool or "").lower()
    if t == "nuclei":
        return ["-rl", str(rps)]              # -rl = max requests/second
    if t == "sqlmap":
        return [f"--delay={iv:.2f}"]           # seconds between requests
    if t == "nikto":
        return ["-Pause", str(secs)]           # seconds between tests
    if t == "ssrfmap":
        return []                              # no native throttle flag
    return []
