"""Subdomain enumeration tool.

Two complementary sources:
  1. Passive — crt.sh certificate-transparency logs (no API key, no traffic to
     the target).
  2. Active — DNS resolution of a common-label wordlist against the registrable
     domain, with a wildcard-DNS guard to avoid false positives.

Enumeration only *discovers and reports* hosts (plus whether each is already in
scope); it never scans them. `registrable_domain()` is pure and unit-tested.
"""
import asyncio
import socket

import httpx

from payloads.subdomains import COMMON_SUBDOMAINS, MULTI_PART_TLDS

_WILDCARD_PROBE = "zzq9x7nope-does-not-exist"
_DNS_CONCURRENCY = 30
_DNS_PER_LOOKUP_TIMEOUT = 3.0
_OVERALL_TIMEOUT = 25.0


def registrable_domain(host: str) -> str:
    """Reduce a hostname to its registrable base domain.

    Uses a small multi-part suffix list so 'a.b.example.co.uk' -> 'example.co.uk'
    and 'shop.example.com' -> 'example.com'.
    """
    host = (host or "").lower().strip().rstrip(".")
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0].split(":", 1)[0]
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last2 = ".".join(labels[-2:])
    if last2 in MULTI_PART_TLDS:
        return ".".join(labels[-3:])
    return last2


async def _crtsh(domain: str) -> set:
    """Query crt.sh certificate transparency logs for subdomains.

    NOTE: intentionally uses a raw httpx client (NOT core.safe_http
    .make_client): crt.sh is a third-party API outside the scan scope, so the
    scope guard would always block it. No auth cookie is attached here."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    found = set()
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
            r = await client.get(url)
            if r.status_code != 200:
                return found
            data = r.json()
    except Exception:
        return found
    for entry in data if isinstance(data, list) else []:
        name_value = str(entry.get("name_value", ""))
        for name in name_value.splitlines():
            name = name.strip().lstrip("*.").lower()
            if name.endswith(domain) and name != domain:
                found.add(name)
    return found


async def _resolve(host: str, sem: asyncio.Semaphore):
    async with sem:
        try:
            infos = await asyncio.wait_for(
                asyncio.to_thread(socket.getaddrinfo, host, None, proto=socket.IPPROTO_TCP),
                timeout=_DNS_PER_LOOKUP_TIMEOUT,
            )
            ips = sorted({i[4][0] for i in infos})
            return host, ips
        except Exception:
            return None


async def _dns_bruteforce(domain: str) -> tuple:
    """Return (resolved[list of (host, ips)], wildcard_bool)."""
    sem = asyncio.Semaphore(_DNS_CONCURRENCY)

    # Wildcard guard: if a random label resolves, DNS brute is unreliable.
    wildcard = await _resolve(f"{_WILDCARD_PROBE}.{domain}", sem)
    if wildcard is not None:
        return [], True

    tasks = [_resolve(f"{label}.{domain}", sem) for label in COMMON_SUBDOMAINS]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    resolved = [r for r in results if isinstance(r, tuple)]
    return resolved, False


class SubdomainTool:
    name = "subdomain"

    def __init__(self, scope):
        self.scope = scope

    def _in_scope(self, host: str) -> bool:
        try:
            allowed = {h.lower() for h in getattr(self.scope, "allowed_hosts", set())}
            return host.lower() in allowed
        except Exception:
            return False

    async def execute(self, url, **kwargs):
        # Derive the registrable domain from the target host.
        host = url
        if "://" in str(url):
            from urllib.parse import urlparse
            host = urlparse(url).hostname or url
        domain = registrable_domain(host)
        if not domain or "." not in domain:
            return {"success": False, "category": "subdomain",
                    "reason": f"Could not derive a base domain from '{url}'"}

        try:
            passive, (active_pair) = await asyncio.wait_for(
                asyncio.gather(_crtsh(domain), _dns_bruteforce(domain)),
                timeout=_OVERALL_TIMEOUT,
            )
        except asyncio.TimeoutError:
            return {"success": True, "candidate": False, "category": "subdomain",
                    "domain": domain, "subdomains": [],
                    "reason": "Subdomain enumeration timed out"}
        except Exception as e:
            return {"success": False, "category": "subdomain", "reason": str(e)}

        active_resolved, wildcard = active_pair
        # Merge: all names from crt.sh + resolved brute-force names.
        names = set(passive)
        for host_name, _ips in active_resolved:
            names.add(host_name)

        subdomains = []
        for name in sorted(names):
            subdomains.append({
                "host": name,
                "source": "crt.sh" if name in passive else "dns",
                "in_scope": self._in_scope(name),
            })

        reason = (f"{len(subdomains)} subdomains of {domain} "
                  f"(crt.sh: {len(passive)}, dns: {len(active_resolved)}"
                  f"{', wildcard DNS — brute skipped' if wildcard else ''})")

        return {
            "success": True,
            "candidate": False,
            "validated": False,
            "category": "subdomain",
            "domain": domain,
            "wildcard_dns": wildcard,
            "subdomains": subdomains,
            "evidence": subdomains[:50],
            "reason": reason,
        }
