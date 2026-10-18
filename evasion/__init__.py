"""Adaptive WAF / security-control evasion for authorized pentesting.

For engagements where the client owns the target and the scanner is explicitly
in scope. When a protective control (WAF, rate limiter, IP filter) blocks an
in-scope test request, this package detects and fingerprints the control and
retries with standard, non-destructive bypass techniques (the same ones Burp /
sqlmap --tamper / wafw00f use) so the authorized test can proceed instead of
silently returning "no vulns" because every payload was dropped.

Every request still passes through ScopeManager.is_allowed() first — evasion
never widens scope, it only changes how an already-authorized request is shaped.
"""
from evasion.waf import (  # noqa: F401
    fingerprint_waf, is_block_response, classify_response, WAF_SIGNATURES,
)
from evasion.bypass import (  # noqa: F401
    USER_AGENTS, ip_spoof_headers, header_bypass_sets, send_adaptive,
)
