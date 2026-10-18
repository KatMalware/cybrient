import re
from urllib.parse import (
    urlparse,
    parse_qsl,
    urlencode,
    urlunparse,
)

import httpx


# Resource names that are PUBLIC by design — reading them by a different id is
# not a privilege violation (a product catalog, blog posts, search, etc. are
# meant to be world-readable). IDOR requires a USER-OWNED / access-controlled
# object, so these are excluded to avoid false positives.
_PUBLIC_RESOURCE_RE = re.compile(
    r'/(?:products?|catalog|categor(?:y|ies)|posts?|articles?|items?|'
    r'search|tags?|public|feed|news|blogs?|reviews?)(?:/|$|\{|\?)',
    re.I)


class IDORTool:
    """Test parameters for Insecure Direct Object References.
    Supports query parameter, REST path-based, and listing endpoint testing."""

    name = "idor"

    # REST API path-based IDOR targets
    API_PATHS = [
        "/api/Users/{id}",
        "/api/Products/{id}",
        "/rest/basket/{id}",
        "/api/BasketItems/{id}",
        "/api/Feedbacks/{id}",
        "/api/Complaints/{id}",
        "/api/Recycles/{id}",
    ]

    # Listing endpoints that expose bulk data
    LIST_ENDPOINTS = [
        "/api/Users/",
        "/api/Cards/",
        "/api/Quantitys/",
        "/api/Deliverys/",
        "/api/SecurityQuestions/",
    ]

    def __init__(self, scope):
        self.scope = scope

    def _build_url(self, url: str, parameter: str, value: str) -> str:
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        params[parameter] = value
        query = urlencode(params, doseq=True)
        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            query,
            parsed.fragment
        ))

    async def execute(self, url: str, parameter: str, original_value: str = "1"):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        test_ids = ["1", "2", "3", "0", "999", "-1"]
        responses = {}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        catchall = getattr(self.scope, "catchall", None)
        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=True, headers=req_headers) as client:
                for test_id in test_ids:
                    test_url = self._build_url(url, parameter, test_id)
                    if not self.scope.is_allowed(test_url):
                        continue
                    res = await client.get(test_url)
                    body = res.text or ""
                    responses[test_id] = {
                        "status": res.status_code,
                        "length": len(body),
                        "catchall": bool(
                            catchall is not None and catchall.matches(
                                res.status_code, body,
                                res.headers.get("content-type", ""))
                        ),
                    }

        except Exception as exc:
            return {"success": False, "error": str(exc)}

        # Flag only when distinct IDs return DIFFERENT real responses with
        # different body lengths — a catch-all/soft-404 page returns the same
        # 200 for every ID, which is NOT an IDOR.
        successful_200s = {
            k: v for k, v in responses.items()
            if v["status"] == 200 and not v.get("catchall")
        }
        unique_lengths = {v["length"] for v in successful_200s.values()}

        # Different IDs returning different bodies is only IDOR for a
        # USER-OWNED resource. On a PUBLIC catalog (products, posts, ...) that's
        # just normal behaviour, so don't flag it.
        _public = bool(_PUBLIC_RESOURCE_RE.search(urlparse(url).path or ""))
        is_idor = (not _public) and len(successful_200s) >= 2 and len(unique_lengths) >= 2

        # -------------------------------------------------
        # REST path-based IDOR testing
        # -------------------------------------------------
        path_findings = []
        list_findings = []
        parsed_url = urlparse(url)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"

        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=True, headers=req_headers) as client:
                path_findings = await self._test_path_idor(client, url)
                list_findings = await self._test_listing_endpoints(client, url)
        except Exception:
            pass

        has_path_idor = len(path_findings) > 0
        has_list_exposure = len(list_findings) > 0
        is_idor = is_idor or has_path_idor or has_list_exposure

        return {
            "success": True,
            "candidate": is_idor,
            "validated": is_idor,
            "category": "idor",
            "url": url,
            "parameter": parameter,
            "responses": responses,
            "path_idor": path_findings,
            "list_exposure": list_findings,
            "reason": (
                "IDOR behavior detected"
                if is_idor
                else "No IDOR detected"
            )
        }

    async def _test_path_idor(self, client, url):
        """Path-based IDOR on the INPUT url's OWN object pattern. If the URL ends
        in a numeric id (…/Resource/123), fetch sibling ids and flag only when a
        USER-OWNED resource returns real, DIFFERING object data. Testing the url
        it was actually given (not a hardcoded Juice-Shop list) means findings are
        never mislabeled onto an unrelated path, and PUBLIC catalogs (products,
        posts, …) are excluded because reading them is not a privilege violation.
        A front-end catch-all is tolerated: each response is judged individually."""
        findings = []
        parsed = urlparse(url)
        path = parsed.path or "/"
        m = re.search(r"^(.*/)(\d+)/?$", path)
        if not m or _PUBLIC_RESOURCE_RE.search(path):
            return findings
        catchall = getattr(self.scope, "catchall", None)
        base = f"{parsed.scheme}://{parsed.netloc}"
        prefix = m.group(1)
        responses = {}
        for test_id in (1, 2, 3):
            full_url = base + prefix + str(test_id)
            if not self.scope.is_allowed(full_url):
                continue
            try:
                res = await client.get(full_url)
            except Exception:
                continue
            if res.status_code != 200:
                continue
            body = res.text or ""
            ctype = (res.headers.get("content-type", "") or "").lower()
            if catchall is not None and catchall.matches(res.status_code, body, ctype):
                continue
            if not ("application/json" in ctype or '"data"' in body or '"id"' in body):
                continue
            responses[test_id] = {"status": res.status_code, "length": len(body)}
        if len(responses) >= 2 and len({v["length"] for v in responses.values()}) >= 2:
            findings.append({
                "type": "path_idor",
                "path_template": prefix + "{id}",
                "accessible_ids": list(responses.keys()),
            })
        return findings

    async def _test_listing_endpoints(self, client, url):
        """Flag the INPUT url when IT is a collection endpoint returning BULK
        identity/PII records without authentication (e.g. /api/Users/ dumping
        every user). Tested as itself (not a hardcoded list), so the finding is
        labeled correctly; public catalogs are excluded."""
        findings = []
        parsed = urlparse(url)
        path = parsed.path or "/"
        if _PUBLIC_RESOURCE_RE.search(path) or not self.scope.is_allowed(url):
            return findings
        catchall = getattr(self.scope, "catchall", None)
        try:
            res = await client.get(url)
        except Exception:
            return findings
        if res.status_code != 200:
            return findings
        body = res.text or ""
        ctype = (res.headers.get("content-type", "") or "").lower()
        if catchall is not None and catchall.matches(res.status_code, body, ctype):
            return findings
        if "application/json" not in ctype:
            return findings
        # Bulk identity/PII exposure: an ARRAY carrying identity fields.
        if "[" in body and any(k in body for k in ('"email"', '"username"', '"password"', '"role"')):
            findings.append({
                "type": "mass_data_exposure",
                "endpoint": path,
                "status": res.status_code,
                "length": len(body),
            })
        return findings
