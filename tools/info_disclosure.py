import re
from urllib.parse import urljoin

from core.safe_http import make_client


_EMAIL_RE = re.compile(r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}')
_SECRET_KEYS = ("password", "passwd", "secret", "token", "access_token",
                "refresh_token", "apikey", "api_key", "private_key",
                "client_secret", "session_id")


def _sensitive_json_hits(body, content_type):
    """Signals that an (unauthenticated) JSON response exposes PII / secrets /
    an identity object. Empty list = nothing sensitive."""
    if "application/json" not in (content_type or "").lower():
        return []
    low = body.lower()
    hits = []
    if _EMAIL_RE.search(body):
        hits.append("email address")
    for k in _SECRET_KEYS:
        if f'"{k}"' in low:
            hits.append(k)
    # A user/identity object returned without authentication.
    if '"id"' in low and ('"role"' in low or '"username"' in low or '"email"' in low):
        hits.append("user identity object")
    seen, out = set(), []
    for h in hits:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


class InfoDisclosureTool:
    """Probe for common information disclosure paths
    such as .env, .git/config, phpinfo, debug pages,
    server-status, and error stack traces."""

    name = "info_disclosure"

    PROBE_PATHS = [
        # Version control
        ("/.git/config", ["[core]", "[remote"], "git_config"),
        ("/.git/HEAD", ["ref: refs/"], "git_head"),
        ("/.svn/entries", ["dir", "svn"], "svn_entries"),

        # Environment / config files
        ("/.env", ["DB_", "APP_", "SECRET", "PASSWORD", "KEY="], "env_file"),
        ("/config.json", ["password", "secret", "key"], "config_json"),
        ("/wp-config.php.bak", ["DB_NAME", "DB_PASSWORD"], "wp_config_backup"),

        # Debug / status pages
        ("/phpinfo.php", ["phpinfo()", "PHP Version"], "phpinfo"),
        ("/server-status", ["Apache Server Status", "Total accesses"], "apache_status"),
        ("/server-info", ["Server Version", "Apache"], "apache_info"),
        ("/.DS_Store", ["\x00\x00\x00\x01Bud1"], "ds_store"),

        # Stack traces / error pages
        ("/debug", ["Traceback", "stack trace", "Exception"], "debug_page"),
        ("/elmah.axd", ["Error Log", "ELMAH"], "elmah"),

        # API documentation
        ("/swagger.json", ["swagger", "openapi", "paths"], "swagger"),
        ("/api-docs", ["swagger", "openapi"], "api_docs"),
        ("/graphql", ["__schema", "query"], "graphql_introspection"),
    ]

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url: str):
        if not self.scope.is_allowed(url):
            return {
                "success": False,
                "error": "URL outside scope"
            }

        results = []
        disclosures = []

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        try:
            async with make_client(self.scope, 
                timeout=8,
                follow_redirects=True,
                headers=req_headers
            ) as client:

                # Detect SPA catch-all routing:
                # Fetch a path that definitely doesn't exist.
                # If the server returns 200, it's a SPA that serves
                # the same index.html for every route.
                baseline_body = None
                try:
                    baseline_resp = await client.get(
                        urljoin(url, "/__cybrient_nonexistent_path_xyz_123__")
                    )
                    if baseline_resp.status_code == 200:
                        baseline_body = baseline_resp.text
                except Exception:
                    pass

                for path, indicators, probe_type in self.PROBE_PATHS:
                    probe_url = urljoin(url, path)

                    if not self.scope.is_allowed(probe_url):
                        continue

                    try:
                        response = await client.get(probe_url)

                        # Only flag 200 responses
                        if response.status_code != 200:
                            results.append({
                                "path": path,
                                "type": probe_type,
                                "status": response.status_code,
                                "triggered": False
                            })
                            continue

                        body = response.text

                        # Skip SPA catch-all: if body matches
                        # the baseline 404 page, this is just
                        # the SPA serving its index.html
                        if baseline_body and body == baseline_body:
                            results.append({
                                "path": path,
                                "type": probe_type,
                                "status": 200,
                                "spa_catchall": True,
                                "triggered": False
                            })
                            continue

                        body_lower = body.lower()

                        # Check for indicator strings
                        hits = [
                            ind for ind in indicators
                            if ind.lower() in body_lower
                        ]

                        triggered = len(hits) > 0

                        results.append({
                            "path": path,
                            "type": probe_type,
                            "status": response.status_code,
                            "content_length": len(body),
                            "indicator_hits": hits[:3],
                            "triggered": triggered
                        })

                        if triggered:
                            disclosures.append({
                                "path": path,
                                "type": probe_type,
                                "indicators": hits[:3]
                            })

                    except Exception as exc:
                        results.append({
                            "path": path,
                            "type": probe_type,
                            "error": str(exc)
                        })

        except Exception as exc:
            return {
                "success": False,
                "error": str(exc)
            }

        # -----------------------------------------------------
        # Discovered API endpoints: probe each for UNAUTHENTICATED
        # sensitive-data exposure (no auth header sent). This reaches
        # per-endpoint routes like /api/auth/me that the step-budget planner
        # may not individually select. Catch-all responses are skipped.
        # -----------------------------------------------------
        api_exposures = []
        discovered = list(getattr(self.scope, "discovered_api_urls", []) or [])
        if discovered:
            catchall = getattr(self.scope, "catchall", None)
            try:
                async with make_client(self.scope, timeout=8, follow_redirects=True) as anon:
                    for api_url in discovered[:120]:
                        if not self.scope.is_allowed(api_url):
                            continue
                        try:
                            r = await anon.get(api_url)
                        except Exception:
                            continue
                        if r.status_code != 200:
                            continue
                        body = r.text or ""
                        ctype = r.headers.get("content-type", "")
                        if catchall is not None and catchall.matches(r.status_code, body, ctype):
                            continue
                        hits = _sensitive_json_hits(body, ctype)
                        if hits:
                            api_exposures.append({
                                "url": api_url,
                                "type": "unauthenticated_api_exposure",
                                "signals": hits[:4],
                            })
            except Exception:
                pass
        for _e in api_exposures:
            disclosures.append({
                "path": _e["url"],
                "type": _e["type"],
                "indicators": _e["signals"],
            })

        candidate = len(disclosures) > 0

        return {
            "success": True,
            "candidate": candidate,
            "validated": candidate,
            "category": "info_disclosure",
            "url": url,
            "disclosures": disclosures,
            "api_exposures": api_exposures,
            "tests": results,
            "reason": (
                f"Information disclosure: "
                f"{', '.join(d['type'] for d in disclosures[:3])}"
                if candidate
                else "No information disclosure detected"
            )
        }
