"""Out-of-band Application Security Testing (OAST) collaborator.

A server that records inbound interactions keyed by a unique token, plus a
client that mints tokens, builds callback payloads, and correlates recorded
interactions back to the token that caused them — the mechanism that *confirms*
BLIND vulnerabilities (blind SSRF / RCE / XXE / SQLi) which leave no tell in the
HTTP response body.

Reachability: the target must be able to REACH the collaborator. A loopback
server works for localhost labs and the offline benchmark; a remote target
needs this run on a publicly reachable host (point scans at it with
``--oast-url`` / ``CYBRIENT_OAST_URL``). The correlation logic is identical
either way.
"""
from oast.server import OASTServer          # noqa: F401
from oast.client import OASTClient           # noqa: F401
