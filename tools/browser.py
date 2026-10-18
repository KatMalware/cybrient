import json as _json
from urllib.parse import urlparse, parse_qsl

try:  # Playwright is optional — the pure helpers below work without it.
    from playwright.async_api import async_playwright
except Exception:  # pragma: no cover - import guard
    async_playwright = None


def _params_from_post(post_data, content_type=""):
    """Extract top-level parameter NAMES from a captured request body
    (JSON object keys or form-encoded keys). Returns a sorted list."""
    if not post_data:
        return []
    ct = (content_type or "").lower()
    body = post_data.strip()
    # JSON body → top-level object keys.
    if "json" in ct or body[:1] in ("{", "["):
        try:
            obj = _json.loads(body)
            if isinstance(obj, dict):
                return sorted(str(k) for k in obj.keys())
        except Exception:
            pass
    # Form-encoded (or multipart-ish) → field names.
    try:
        return sorted({k for k, _ in parse_qsl(body, keep_blank_values=True)})
    except Exception:
        return []


def build_api_inventory(network_requests, target):
    """Turn captured network requests into a dynamic-endpoint inventory.

    Keeps any same-origin request that is a real application endpoint — not
    just ``/api//rest`` paths but ANY XHR/fetch or state-changing request. This
    is what lets SPA / lesson apps (e.g. WebGoat's ``/WebGoat/SqlInjection/...``
    XHRs) surface at all; the old ``/api//rest``-only filter dropped them.
    Each entry carries both query and request-body parameter names so the
    injection tools know what to fuzz."""
    inventory = []
    seen = set()

    target_parsed = urlparse(target)
    target_origin = (
        target_parsed.scheme,
        target_parsed.netloc,
    )

    for request in network_requests:
        if not isinstance(request, dict):
            continue

        method = request.get("method", "GET").upper()
        request_url = request.get("url")

        if not request_url:
            continue

        parsed = urlparse(request_url)

        if (
            parsed.scheme,
            parsed.netloc,
        ) != target_origin:
            continue

        resource_type = request.get("resource_type", "")

        # Static assets are never attack surface.
        if resource_type in {"image", "font", "stylesheet", "script", "media", "manifest"}:
            continue

        path = parsed.path

        # Also drop static-ish resources by extension even when the browser
        # reported them as xhr/fetch (SPA template/JS/JSON/asset loads). These
        # carry no injectable parameters — keeping them is pure noise.
        _plow = path.lower()
        if _plow.endswith((".js", ".css", ".map", ".html", ".htm", ".png", ".jpg",
                           ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
                           ".ttf", ".lesson")):
            continue

        # Keep a request if it is a genuine application endpoint:
        #   - a classic API path (/api//rest), OR
        #   - an XHR/fetch call (dynamic endpoint the SPA talks to), OR
        #   - any state-changing method (POST/PUT/PATCH/DELETE).
        is_api_path = path.startswith(("/api/", "/rest/"))
        is_xhr = resource_type in {"xhr", "fetch"}
        is_state_changing = method in {"POST", "PUT", "PATCH", "DELETE"}
        if not (is_api_path or is_xhr or is_state_changing):
            continue

        query_parameters = [
            key
            for key, _ in parse_qsl(
                parsed.query,
                keep_blank_values=True,
            )
        ]
        body_parameters = _params_from_post(
            request.get("post_data"),
            request.get("content_type", ""),
        )

        key = (
            method,
            path,
            tuple(sorted(query_parameters)),
            tuple(body_parameters),
        )

        if key in seen:
            continue

        seen.add(key)

        inventory.append({
            "method": method,
            "path": path,
            "query_parameters": query_parameters,
            "body_parameters": body_parameters,
            "resource_type": resource_type,
            "url": request_url,
        })

    return inventory


class BrowserTool:

    name = "browser"

    # Navigable in-page items that drive an SPA to load a new view (and its
    # XHRs). Hash-routes + common menu/nav patterns + collapsible categories.
    _NAV_SELECTOR = (
        'a[href^="#"], a[href*="#"], nav a, .nav a, .list-group-item, '
        '[role="menuitem"], li.nav-item a, .menu a, ul.nav li a, '
        '[data-toggle], [class*="lesson"], [class*="category"] a, '
        '.sidebar a, aside a'
    )
    # Never click controls that log out / destroy state.
    _DANGEROUS = (
        "logout", "log out", "sign out", "signout", "delete", "remove",
        "reset", "destroy", "deactivate", "drop", "logoff", "log off",
    )
    _MAX_CLICKS = 50       # total click budget across all depth levels
    _MAX_DEPTH = 3         # how many nested levels of menu to expand
    _MAX_SECONDS = 45      # hard wall-clock budget for the whole walk
    # Common SPA entry paths to try when the given URL is a bare shell / login
    # redirect and no navigation was found on it.
    _ENTRY_SUFFIXES = (
        "start.mvc", "", "index.html", "home", "app", "dashboard", "#/",
    )

    def __init__(self, scope):
        self.scope = scope

    async def _collect_nav(self, page):
        """Snapshot current view's navigable items as (text, href) pairs."""
        try:
            return await page.eval_on_selector_all(
                self._NAV_SELECTOR,
                """els => els.map(e => ({
                    text: (e.innerText || e.textContent || '').trim().slice(0, 60),
                    href: e.getAttribute('href') || ''
                }))"""
            )
        except Exception:
            return []

    async def _click_one(self, page, text, href) -> bool:
        """Click a single nav item by href (hash routes) or exact text."""
        try:
            if href:
                locator = page.locator(f'[href="{href}"]').first
            elif text:
                locator = page.get_by_text(text, exact=True).first
            else:
                return False
            await locator.click(timeout=2000)
            # Short settle — the XHR usually fires immediately; we don't need a
            # full networkidle (which can block for seconds per click).
            try:
                await page.wait_for_load_state("networkidle", timeout=1500)
            except Exception:
                await page.wait_for_timeout(300)
            return True
        except Exception:
            return False

    def _nav_noise(self, text, href) -> bool:
        """Redundant/expensive items to skip: language switches (same lessons
        reloaded per locale) and empty hrefs that re-render nothing new."""
        h = href.lower()
        if "lang=" in h:            # 5 locales × every lesson = pure duplication
            return True
        return False

    async def _explore_spa(self, page) -> int:
        """Multi-level BFS over safe in-page navigation so nested SPA menus
        (collapsible categories → lessons → sub-views) load their XHRs. New
        items that appear AFTER a click are followed up to ``_MAX_DEPTH``.
        Bounded by click count AND a wall-clock budget; returns clicks made."""
        import time
        deadline = time.monotonic() + self._MAX_SECONDS
        seen = set()
        clicked = 0

        # Wait for the nav/menu to actually render (SPA menus like WebGoat's are
        # built by JS after an XHR — collecting too early finds nothing).
        try:
            await page.wait_for_selector(self._NAV_SELECTOR, timeout=3000)
        except Exception:
            pass

        def _safe(text, href):
            label = (text + " " + href).lower()
            return not any(bad in label for bad in self._DANGEROUS)

        def _consider(cand, depth, frontier):
            t = (cand.get("text") or "").strip()
            h = (cand.get("href") or "").strip()
            key = (t, h)
            if (t or h) and key not in seen and _safe(t, h) and not self._nav_noise(t, h):
                seen.add(key)
                frontier.append((t, h, depth))

        frontier = []
        for cand in await self._collect_nav(page):
            _consider(cand, 0, frontier)

        while frontier and clicked < self._MAX_CLICKS:
            if time.monotonic() > deadline:
                break
            text, href, depth = frontier.pop(0)
            if not await self._click_one(page, text, href):
                continue
            clicked += 1
            # Discover items revealed by this click (nested lessons / submenus).
            if depth + 1 < self._MAX_DEPTH:
                for cand in await self._collect_nav(page):
                    _consider(cand, depth + 1, frontier)
        return clicked

    async def execute(self, url: str):

        if not self.scope.is_allowed(url):
            return {
                "success": False,
                "error": "URL outside scope",
            }

        network_requests = []
        javascript_sources = {}

        try:
            async with async_playwright() as p:

                browser = await p.chromium.launch(
                    headless=True
                )

                page = await browser.new_page()

                # Carry the authenticated session into the browser so SPA /
                # lesson apps behind a login wall actually render (otherwise we
                # harvest only the login page). A cookie session MUST go into
                # the browser's cookie jar (context.add_cookies) — setting a
                # "Cookie" request header does NOT authenticate, because the
                # login page's own Set-Cookie overrides it in the jar. A bearer
                # token is an auth HEADER, so that path still uses extra headers.
                cookie_val = getattr(self.scope, "cookie", None)
                if cookie_val:
                    header_name = getattr(self.scope, "auth_header_name", "Cookie")
                    if header_name.lower() == "cookie":
                        try:
                            origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
                            jar = []
                            for part in str(cookie_val).split(";"):
                                if "=" in part:
                                    name, value = part.strip().split("=", 1)
                                    if name:
                                        jar.append({"name": name, "value": value, "url": origin})
                            if jar:
                                await page.context.add_cookies(jar)
                        except Exception as exc:
                            print(f"[!] Browser: could not seed session cookies: {exc}")
                    else:
                        try:
                            await page.set_extra_http_headers({header_name: cookie_val})
                        except Exception as exc:
                            print(f"[!] Browser: could not set auth header: {exc}")

                target_parsed = urlparse(url)
                target_origin = (
                    target_parsed.scheme,
                    target_parsed.netloc,
                )

                async def capture_request(request):
                    request_parsed = urlparse(
                        request.url
                    )

                    if (
                        request_parsed.scheme,
                        request_parsed.netloc,
                    ) != target_origin:
                        return

                    # Capture the request body (for POST/PUT/PATCH) so the
                    # inventory knows the body parameter names to fuzz.
                    post_data = None
                    try:
                        post_data = request.post_data
                    except Exception:
                        post_data = None
                    content_type = ""
                    try:
                        hdrs = request.headers or {}
                        content_type = hdrs.get("content-type", "")
                    except Exception:
                        content_type = ""

                    network_requests.append({
                        "method": request.method,
                        "url": request.url,
                        "resource_type":
                            request.resource_type,
                        "post_data": post_data,
                        "content_type": content_type,
                    })

                page.on(
                    "request",
                    capture_request
                )

                await page.goto(
                    url,
                    wait_until="networkidle",
                    timeout=15000,
                )

                await page.wait_for_timeout(1000)

                title = await page.title()

                links = await page.eval_on_selector_all(
                    "a[href]",
                    """
                    elements =>
                        elements
                        .map(e => e.href)
                        .filter(Boolean)
                    """
                )

                script_urls = await page.eval_on_selector_all(
                    "script[src]",
                    """
                    elements =>
                        elements
                        .map(e => e.src)
                        .filter(Boolean)
                    """
                )

                for script_url in script_urls:

                    if not self.scope.is_allowed(
                        script_url
                    ):
                        continue

                    try:
                        js_response = (
                            await page.request.get(
                                script_url,
                                timeout=10000,
                            )
                        )

                        if js_response.ok:
                            javascript_sources[
                                script_url
                            ] = await js_response.text()

                    except Exception as exc:
                        print(
                            f"[!] Failed to fetch JS "
                            f"{script_url}: {exc}"
                        )

                # ── Interactive SPA exploration ───────────────────────
                # Static pages expose their endpoints as hrefs; SPA / lesson
                # apps (WebGoat etc.) load each view's endpoints only AFTER a
                # menu item is clicked. Click through the navigable in-page
                # items (bounded, safe, multi-level) so those XHRs fire and
                # land in the api_inventory. Skips destructive/auth controls.
                try:
                    explored = await self._explore_spa(page)
                except Exception as exc:
                    print(f"[!] SPA exploration skipped: {exc}")
                    explored = 0

                # Entry-point resolution: if the given URL was a bare shell or
                # a login redirect (no navigation found), try common SPA entry
                # routes (start.mvc, /, home, #/, …) and explore the first one
                # that actually exposes a menu. This is what reaches WebGoat's
                # /start.mvc lesson menu when pointed at the bare base URL.
                if explored == 0:
                    base = url.rstrip("/")
                    # Trim a trailing file segment (e.g. /WebGoat) stays; a
                    # trailing .mvc/.html page is replaced by the suffix.
                    root = base.rsplit("/", 1)[0] if base.rsplit("/", 1)[-1].count(".") else base
                    tried = set()
                    for suffix in self._ENTRY_SUFFIXES:
                        entry = (base + "/" + suffix) if suffix and not suffix.startswith("#") else (
                            base + suffix if suffix else base + "/")
                        if entry in tried or not self.scope.is_allowed(entry):
                            continue
                        tried.add(entry)
                        try:
                            await page.goto(entry, wait_until="domcontentloaded", timeout=12000)
                            await page.wait_for_timeout(500)
                            explored = await self._explore_spa(page)
                        except Exception:
                            continue
                        if explored > 0:
                            print(f"[*] Browser: SPA menu reached via entry {entry} "
                                  f"({explored} views)")
                            break

                await browser.close()

        except Exception as exc:

            print(
                f"[!] Browser tool error: {exc}"
            )

            # Build API inventory from whatever
            # network data was captured before crash
            partial_inventory = build_api_inventory(
                network_requests,
                url,
            )

            return {
                "success": False,
                "url": url,
                "title": None,
                "links": [],
                "error": str(exc),
                "network_requests":
                    network_requests,
                "api_inventory":
                    partial_inventory,
                "javascript_sources":
                    javascript_sources,
            }

        api_inventory = build_api_inventory(
            network_requests,
            url,
        )

        return {
            "success": True,
            "url": url,
            "title": title,
            "links": links,
            "spa_views_explored": explored,
            "network_requests":
                network_requests,
            "api_inventory":
                api_inventory,
            "javascript_sources":
                javascript_sources,
        }
