import re
import httpx

from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urldefrag


# Hosts that are never an app's own backend (CDNs, fonts, analytics, standards).
_NOISE_HOST_RE = re.compile(
    r'(?:^|\.)(?:w3\.org|googleapis\.com|gstatic\.com|google-analytics\.com|'
    r'googletagmanager\.com|cloudflare\.com|cloudflareinsights\.com|jsdelivr\.net|'
    r'unpkg\.com|cdnjs\.|sentry\.io|segment\.(?:io|com)|facebook\.|doubleclick\.|'
    r'schema\.org|example\.(?:com|org)|mozilla\.org|github\.io)', re.I)

# API-ish route prefixes an SPA calls on its backend. The first path segment must
# match one of these exactly; sub-segments are then captured.
_API_PATH_RE = re.compile(
    r"""["'`](/(?:api|rest|auth|admin|graphql|oauth|v\d+|users|login|logout|"""
    r"""signup|register|account|session|token|profile|orders|products|payments|"""
    r"""search|upload|files|messages|notifications|analytics)"""
    r"""(?:/[A-Za-z0-9._\-]+)*/?)""", re.I)


def _extract_backend_urls(js_content, scanned_host):
    """Absolute http(s) origins the SPA talks to — usually its API backend on a
    DIFFERENT host than the static front-end (that's where the real bugs live).
    Returns distinct scheme://host[:port], excluding the scanned host and known
    CDN/analytics/standards noise."""
    out = {}
    for m in re.findall(r'https?://[A-Za-z0-9.\-]+(?::\d+)?', js_content):
        p = urlparse(m)
        host = (p.hostname or "").lower()
        if not host or "." not in host:
            continue
        if host == (scanned_host or "").lower():
            continue
        if _NOISE_HOST_RE.search(host):
            continue
        out[f"{p.scheme}://{p.netloc}"] = True
    return sorted(out)


def _extract_api_paths(js_content):
    """API route paths referenced in JS (broader than just /api,/rest)."""
    found = set()
    for m in _API_PATH_RE.findall(js_content):
        path = m.rstrip('/\\"\'`')
        if path and 2 <= len(path) <= 120:
            found.add(path)
    return sorted(found)


def _seed_backend_routes(backend_urls, api_paths, allowed_hosts, cap=400):
    """Build full URLs for discovered API routes on IN-SCOPE backend origins so
    the vuln tools actively test them. Tries both the bare path and the common
    "/api" prefix. Backend origins whose host is NOT in ``allowed_hosts`` are
    skipped entirely — testing another host requires its own authorization."""
    allowed = {h.lower() for h in (allowed_hosts or set())}
    out, seen = [], set()
    for origin in sorted(backend_urls):
        if (urlparse(origin).hostname or "").lower() not in allowed:
            continue
        for p in sorted(api_paths):
            variants = [p] if p.startswith("/api") else [p, "/api" + p]
            for v in variants:
                full = origin.rstrip("/") + v
                if full not in seen:
                    seen.add(full)
                    out.append(full)
                    if len(out) >= cap:
                        return out
    return out


class CrawlerTool:

    name = "crawl"

    def __init__(
        self,
        scope,
        max_pages=20
    ):
        self.scope = scope
        self.max_pages = max_pages

    async def execute(
        self,
        url: str
    ):

        # -------------------------------------------------
        # Scope check
        # -------------------------------------------------

        if not self.scope.is_allowed(url):

            return {
                "success": False,
                "error": (
                    "URL is outside "
                    "the allowed scope"
                )
            }

        # -------------------------------------------------
        # Crawl state
        # -------------------------------------------------

        visited = set()

        queue = [url]

        pages = []
        endpoints = set()
        forms = []
        parameters = set()
        javascript = set()
        api_endpoints = set()
        # Absolute backend/API origins referenced in JS — often a DIFFERENT host
        # than the static front-end (that's where a real SPA's app/API lives).
        backend_urls = set()
        _scanned_host = (urlparse(url).hostname or "")

        # NEW:
        # URL -> actual JavaScript source
        javascript_sources = {}

        # -------------------------------------------------
        # HTTP client
        # -------------------------------------------------

        from tools.http_headers import build_headers
        headers = build_headers(self.scope)
        challenge_detected = None

        # Fingerprint catch-all / soft-404 behaviour once, up front, so every
        # later tool can tell a real endpoint from a SPA's generic 200 page.
        try:
            from recon import baseline as _baseline
            await _baseline.ensure(self.scope, url, headers)
        except Exception:
            pass

        # Scope-guarded client: every request AND every redirect hop is
        # re-validated against the authorization scope at the transport layer,
        # so a target redirect cannot walk the crawler off-scope or into cloud
        # metadata (169.254.169.254). Off-scope hops return a 403 block.
        from core.safe_http import make_client
        async with make_client(
            self.scope,
            follow_redirects=True,
            timeout=30,
            headers=headers
        ) as client:

            while (
                queue
                and len(visited)
                < self.max_pages
            ):

                current_url = queue.pop(0)

                if current_url in visited:
                    continue

                # Scope check for every URL
                if not self.scope.is_allowed(
                    current_url
                ):
                    continue

                print(
                    f"[*] Crawling: {current_url}"
                )

                # -------------------------------------------------
                # Request
                # -------------------------------------------------

                try:

                    response = await client.get(
                        current_url
                    )

                except Exception as exc:

                    # Auto-retry with HTTPS if HTTP fails
                    if current_url.startswith("http://"):
                        https_url = current_url.replace("http://", "https://", 1)
                        try:
                            print(
                                f"[*] HTTP failed, trying HTTPS: "
                                f"{https_url}"
                            )
                            response = await client.get(
                                https_url
                            )
                            # Update the URL references for HTTPS
                            current_url = https_url
                        except Exception as exc2:
                            print(
                                f"[!] Request failed: "
                                f"{current_url} "
                                f"({type(exc).__name__}: {exc})"
                            )
                            continue
                    else:
                        print(
                            f"[!] Request failed: "
                            f"{current_url} "
                            f"({type(exc).__name__}: {exc})"
                        )
                        continue

                visited.add(
                    current_url
                )

                content_type = (
                    response.headers.get(
                        "content-type",
                        ""
                    )
                )

                print(
                    f"[*] GET {current_url} -> "
                    f"{response.status_code} "
                    f"{content_type}"
                )

                # -------------------------------------------------
                # Bot-protection challenge detection
                # -------------------------------------------------
                if challenge_detected is None:
                    from tools.http_headers import detect_bot_challenge
                    try:
                        _body = response.text
                    except Exception:
                        _body = ""
                    challenge_detected = detect_bot_challenge(
                        response.status_code, response.headers, _body
                    )
                    if challenge_detected:
                        print(
                            f"[!] Bot-protection challenge detected: {challenge_detected}. "
                            f"The target serves a JS interstitial that non-browser clients "
                            f"cannot solve — recon will be blind. Fixes: temporarily disable "
                            f"the challenge/WAF for testing, scan with authenticated clearance "
                            f"cookies (--cookie), or test a local target."
                        )
                        break

                # -------------------------------------------------
                # Parse URL
                # -------------------------------------------------

                parsed = urlparse(
                    current_url
                )

                if parsed.path:
                    endpoints.add(
                        parsed.path
                    )

                # =================================================
                # JAVASCRIPT
                # =================================================

                if (
                    "javascript"
                    in content_type.lower()
                    or current_url.endswith(
                        ".js"
                    )
                ):

                    js_content = response.text

                    print(
                        f"[*] JavaScript discovered: "
                        f"{current_url}"
                    )

                    # ---------------------------------------------
                    # Save actual source
                    # ---------------------------------------------

                    javascript.add(
                        current_url
                    )

                    javascript_sources[
                        current_url
                    ] = js_content

                    # ---------------------------------------------
                    # API endpoint discovery
                    # ---------------------------------------------

                    # Pattern 1: Quoted strings "/api/..." or '/api/...'
                    matches = re.findall(
                        r"""[\"'](\/api\/[^\"'?#\s]+)""",
                        js_content
                    )

                    # Pattern 2: Template literals `/api/...`
                    # (SPA frameworks like Angular/React compile to these)
                    tpl_api = re.findall(
                        r'`(/(?:api|rest)/[^`?#\s{]+)',
                        js_content
                    )
                    matches.extend(tpl_api)

                    # Pattern 3: Concatenated strings like +"/api/Feedbacks"
                    concat_api = re.findall(
                        r'[+\s]["\'](/(?:api|rest)/[^"\'?#\s]+)',
                        js_content
                    )
                    matches.extend(concat_api)

                    for match in set(matches):

                        api_endpoints.add(
                            match
                        )

                        print(
                            f"[*] API endpoint "
                            f"discovered: {match}"
                        )

                    # ---------------------------------------------
                    # Common REST endpoint discovery
                    # ---------------------------------------------

                    rest_matches = re.findall(
                        r"""[\"'](\/rest\/[^\"'?#\s]+)""",
                        js_content
                    )

                    for match in rest_matches:

                        api_endpoints.add(
                            match
                        )

                        print(
                            f"[*] REST endpoint "
                            f"discovered: {match}"
                        )

                    # ---------------------------------------------
                    # SPA backend discovery: the real API frequently lives on a
                    # DIFFERENT host, referenced as an absolute URL inside the JS
                    # bundle. Surface it (scope-gated: we report it, we do NOT
                    # auto-scan another host without authorization).
                    # ---------------------------------------------
                    for _burl in _extract_backend_urls(js_content, _scanned_host):
                        if _burl not in backend_urls:
                            backend_urls.add(_burl)
                            print(f"[*] Backend API base discovered in JS: {_burl}")

                    # Broader API route discovery (/auth, /admin, /v1, /graphql,
                    # ... not only /api and /rest).
                    for _p in _extract_api_paths(js_content):
                        if _p not in api_endpoints:
                            api_endpoints.add(_p)
                            print(f"[*] API route discovered in JS: {_p}")

                    continue

                # =================================================
                # ONLY PARSE HTML
                # =================================================

                if (
                    "text/html"
                    not in content_type.lower()
                ):
                    continue

                soup = BeautifulSoup(
                    response.text,
                    "lxml"
                )

                # =================================================
                # PAGE INFORMATION
                # =================================================

                pages.append({
                    "url": current_url,

                    "status_code":
                        response.status_code,

                    "title": (
                        soup.title.get_text(
                            strip=True
                        )
                        if soup.title
                        else None
                    )
                })

                # =================================================
                # JAVASCRIPT FILE DISCOVERY
                # =================================================

                for script in soup.find_all(
                    "script",
                    src=True
                ):

                    js_url = urljoin(
                        current_url,
                        script["src"]
                    )

                    if not self.scope.is_allowed(
                        js_url
                    ):
                        continue

                    print(
                        f"[*] JS discovered: "
                        f"{js_url}"
                    )

                    javascript.add(
                        js_url
                    )

                    if js_url not in visited:

                        queue.append(
                            js_url
                        )

                # =================================================
                # LINK DISCOVERY
                # =================================================

                for tag in soup.find_all(
                    "a",
                    href=True
                ):

                    # Strip the #fragment: on SPAs (Next.js/React) links like
                    # #about / #skills / #projects are all the SAME document, so
                    # keeping the fragment made the crawler re-fetch one page many
                    # times and burn the page budget. Defragging collapses them.
                    next_url = urldefrag(
                        urljoin(current_url, tag["href"])
                    )[0]

                    parsed_next = urlparse(
                        next_url
                    )

                    # Only HTTP(S)
                    if (
                        parsed_next.scheme
                        not in (
                            "http",
                            "https"
                        )
                    ):
                        continue

                    # ---------------------------------------------
                    # Queue & Normalize URL
                    # ---------------------------------------------

                    if not self.scope.is_allowed(
                        next_url
                    ):
                        continue

                    if (
                        next_url not in visited
                        and next_url not in queue
                    ):
                        queue.append(
                            next_url
                        )

                    clean_url = next_url

                    # ---------------------------------------------
                    # Endpoint
                    # ---------------------------------------------

                    if parsed_next.path:

                        endpoints.add(
                            parsed_next.path
                        )

                    # ---------------------------------------------
                    # Query parameters
                    # ---------------------------------------------

                    if parsed_next.query:

                        for item in (
                            parsed_next.query.split(
                                "&"
                            )
                        ):

                            if "=" not in item:
                                continue

                            parameter = (
                                item.split(
                                    "=",
                                    1
                                )[0]
                            )

                            if parameter:

                                parameters.add(
                                    parameter
                                )

                # =================================================
                # FORM DISCOVERY
                # =================================================

                for form in soup.find_all(
                    "form"
                ):

                    action = urljoin(
                        current_url,
                        form.get(
                            "action",
                            ""
                        )
                    )

                    method = form.get(
                        "method",
                        "GET"
                    ).upper()

                    form_parameters = []

                    for field in form.find_all(
                        [
                            "input",
                            "textarea",
                            "select"
                        ]
                    ):

                        name = field.get(
                            "name"
                        )

                        if not name:
                            continue

                        form_parameters.append(
                            name
                        )

                        parameters.add(
                            name
                        )

                    forms.append({
                        "page":
                            current_url,

                        "action":
                            action,

                        "method":
                            method,

                        "parameters":
                            form_parameters
                    })

                    print(
                        f"[*] Form discovered: "
                        f"{method} {action}"
                    )

        # =================================================
        # RESULT
        # =================================================

        print(
            f"[*] Crawl completed: "
            f"{len(visited)} pages visited"
        )

        # ---------------------------------------------------------
        # Seed discovered API routes onto any IN-SCOPE backend origin as full
        # URLs, so the vuln tools actually test them. Tries both the bare path
        # and the common "/api" prefix (SPAs usually mount the API under /api).
        # A backend host that is NOT in scope is reported only, never seeded /
        # scanned — testing another host needs its own authorization.
        # ---------------------------------------------------------
        _seeds = _seed_backend_routes(
            backend_urls, api_endpoints,
            getattr(self.scope, "allowed_hosts", set()))
        for _full in _seeds:
            endpoints.add(_full)
        if _seeds:
            print(f"[*] Seeded {len(_seeds)} discovered API route(s) onto "
                  f"in-scope backend(s) for active testing")

        # Record ALL discovered full API URLs (in-scope) so info_disclosure can
        # probe each one for unauthenticated sensitive-data exposure — this is
        # what reaches per-endpoint routes like /api/auth/me that the step-budget
        # planner might not otherwise select.
        try:
            _primary = urlparse(url)
            _primary_origin = f"{_primary.scheme}://{_primary.netloc}"
            _probe = list(_seeds)
            for _p in sorted(api_endpoints):
                _probe.append(_primary_origin.rstrip("/") + _p)
            _bucket = self.scope.discovered_api_urls
            if not isinstance(_bucket, list):
                _bucket = []
                self.scope.discovered_api_urls = _bucket
            for _u in _probe:
                if _u not in _bucket and len(_bucket) < 500:
                    _bucket.append(_u)
        except Exception:
            pass

        if backend_urls:
            print(f"[!] SPA calls {len(backend_urls)} off-host backend(s): "
                  f"{', '.join(sorted(backend_urls))}")
            print("    -> The real API/attack surface is there, not on the static "
                  "front-end. Re-run against it (if you're authorized):")
            for _b in sorted(backend_urls):
                print(f"       cybrient scan -t {_b}")

        return {
            "success": True,

            "pages": pages,

            "endpoints": sorted(
                endpoints
            ),

            "forms": forms,

            "parameters": sorted(
                parameters
            ),

            "javascript": sorted(
                javascript
            ),

            "javascript_sources":
                javascript_sources,

            "api_endpoints": sorted(
                api_endpoints
            ),

            # Off-host backend origins the SPA talks to (reported, not scanned —
            # scanning another host needs its own authorization/scope).
            "backend_urls": sorted(
                backend_urls
            ),

            "pages_crawled":
                len(visited),

            "blocked_by_challenge":
                challenge_detected,
        }
