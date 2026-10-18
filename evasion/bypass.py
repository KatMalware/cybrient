"""Request-level bypass techniques + an adaptive sender.

These are standard, non-destructive techniques used by wafw00f / Burp / sqlmap
--tamper to get an authorized test request past a protective control:
  * trusted-IP header spoofing (X-Forwarded-For & friends) -- many WAFs and
    origin servers whitelist 127.0.0.1 / internal ranges; if that bypasses the
    block it is itself a reportable misconfiguration.
  * User-Agent rotation (some controls block on UA reputation).
  * benign header shaping (XHR / Referer / alternate Content-Type).
  * jitter on rate-limit (429) responses.

Payload-level evasion (encoding/obfuscation of the injection string itself)
lives in payloads/mutators.py + payload_db.augment(); this module handles the
transport around it. Scope is always re-checked before sending.
"""
from __future__ import annotations

import asyncio
import random
from urllib.parse import urlparse

from evasion.waf import is_block_response, fingerprint_waf

USER_AGENTS = [
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
     "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
     "(KHTML, like Gecko) Version/17.4 Safari/605.1.15"),
    ("Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
     "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"),
    ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
]

# Internal / trusted IPs commonly whitelisted upstream of a WAF.
_TRUSTED_IPS = ["127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "localhost"]

_IP_HEADER_NAMES = [
    "X-Forwarded-For", "X-Real-IP", "X-Originating-IP", "X-Client-IP",
    "X-Remote-IP", "X-Remote-Addr", "True-Client-IP", "CF-Connecting-IP",
    "X-Forwarded-Host", "Forwarded",
]


def ip_spoof_headers(ip: str | None = None) -> dict:
    """Build a full set of client-IP headers pointing at a trusted address."""
    ip = ip or _TRUSTED_IPS[0]
    h = {name: ip for name in _IP_HEADER_NAMES if name != "Forwarded"}
    h["Forwarded"] = f"for={ip};host=localhost;proto=https"
    return h


def header_bypass_sets(url: str = "") -> list:
    """Ordered list of (technique_name, extra_headers) to try. The first entry
    is the no-op baseline so an unblocked request returns on attempt #1."""
    origin = ""
    try:
        p = urlparse(url)
        origin = f"{p.scheme}://{p.netloc}/"
    except Exception:
        pass
    sets = [
        ("baseline", {}),
        ("ip-spoof-localhost", ip_spoof_headers("127.0.0.1")),
        ("ua-rotation", {"User-Agent": random.choice(USER_AGENTS)}),
        ("ip-spoof-internal", ip_spoof_headers("10.0.0.1")),
        ("xhr+referer", {"X-Requested-With": "XMLHttpRequest", "Referer": origin,
                         "Origin": origin.rstrip("/")}),
        ("ip-spoof+ua", {**ip_spoof_headers("192.168.1.1"),
                         "User-Agent": random.choice(USER_AGENTS)}),
        ("alt-content-type", {"Content-Type": "application/json",
                              "Accept": "application/json, text/plain, */*"}),
        ("googlebot", {"User-Agent": USER_AGENTS[-1],
                       "From": "googlebot(at)googlebot.com"}),
    ]
    return sets


async def _send(client, method, url, params, data, json, headers):
    m = (method or "GET").upper()
    if m == "POST":
        return await client.post(url, params=params, data=data, json=json, headers=headers)
    if m == "PUT":
        return await client.put(url, params=params, data=data, json=json, headers=headers)
    if m == "HEAD":
        return await client.head(url, params=params, headers=headers)
    return await client.get(url, params=params, headers=headers)


async def send_adaptive(client, method, url, scope=None, *, params=None,
                        data=None, json=None, headers=None, max_attempts: int = 8,
                        jitter: bool = True):
    """Send `method url`; if a control blocks it, retry with escalating
    request-level bypass techniques. Returns (response_or_None, meta).

    meta = {blocked, bypassed, waf, technique, attempts, reason}
    """
    meta = {"blocked": False, "bypassed": False, "waf": None,
            "technique": None, "attempts": 0, "reason": "", "headers": {}}

    if scope is not None and not scope.is_allowed(url):
        meta["reason"] = "out of scope"
        return None, meta

    base = dict(headers or {})
    # If a prior WAF probe already found working bypass headers, try them first.
    pre = dict(getattr(scope, "bypass_headers", None) or {})
    strategies = header_bypass_sets(url)
    if pre:
        strategies = [("learned-bypass", pre)] + strategies

    last = None
    for i, (tech, extra) in enumerate(strategies[:max_attempts]):
        merged = {**base, **extra}
        try:
            r = await _send(client, method, url, params, data, json, merged)
        except Exception as e:
            meta["reason"] = str(e)
            continue
        meta["attempts"] = i + 1
        last = r
        blocked, reason = is_block_response(r.status_code, r.headers, r.text)
        if not meta["waf"]:
            try:
                meta["waf"] = fingerprint_waf(dict(r.headers), list(r.cookies.keys()), r.text)
            except Exception:
                pass
        if not blocked:
            meta["blocked"] = (i > 0)      # was blocked before this worked
            meta["bypassed"] = (i > 0 or bool(pre))
            meta["technique"] = tech
            meta["reason"] = reason
            meta["headers"] = dict(extra)  # the header set that got through
            return r, meta
        meta["blocked"] = True
        meta["reason"] = reason
        if r.status_code == 429 and jitter:
            await asyncio.sleep(random.uniform(0.8, 2.5))
    return last, meta
