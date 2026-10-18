"""Shared realistic browser HTTP headers.

Many hosts (Vercel, Cloudflare, generic WAFs) return 403 to the default
`python-httpx/x.y` User-Agent and to requests missing normal browser headers.
Sending a realistic header set makes the scanner's requests look like ordinary
navigation, which greatly reduces spurious 403/blocked responses during recon.
"""

DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

DEFAULT_HEADERS = {
    "User-Agent": DEFAULT_UA,
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/apng,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Cache-Control": "max-age=0",
}


def build_headers(scope=None, extra: dict | None = None) -> dict:
    """Return browser-like headers, merging the scope cookie and any extras."""
    headers = dict(DEFAULT_HEADERS)
    if scope is not None and getattr(scope, "cookie", None):
        name = getattr(scope, "auth_header_name", "Cookie")
        headers[name] = scope.cookie
    # Carry any bypass headers the `waf` tool learned (IP-spoof, UA, etc.) so
    # every tool that builds headers through here transparently gets past the
    # control that was already defeated once.
    if scope is not None:
        learned = getattr(scope, "bypass_headers", None)
        if learned:
            headers.update(learned)
    if extra:
        headers.update(extra)
    return headers


def detect_bot_challenge(status_code: int, headers=None, body: str = "") -> str | None:
    """Detect a JS bot-protection interstitial (Vercel/Cloudflare/Akamai).

    These return a challenge page (often HTTP 403/503) that only a real browser
    can solve, so an httpx/requests client sees no real content. Returns a short
    vendor label when a challenge is detected, else None.
    """
    h = {}
    try:
        for k, v in (headers or {}).items():
            h[str(k).lower()] = str(v)
    except Exception:
        h = {}
    body_l = (body or "")[:4000].lower()

    if h.get("x-vercel-mitigated") == "challenge" or "vercel security checkpoint" in body_l:
        return "Vercel Attack Challenge Mode"
    if "cf-mitigated" in h or "just a moment..." in body_l or "challenge-platform" in body_l \
            or "cf-chl" in body_l:
        return "Cloudflare challenge"
    if "_abck" in h.get("set-cookie", "").lower() or "ak_bmsc" in h.get("set-cookie", "").lower():
        return "Akamai Bot Manager"
    if status_code in (403, 503) and ("captcha" in body_l or "are you a robot" in body_l):
        return "CAPTCHA / bot challenge"
    return None
