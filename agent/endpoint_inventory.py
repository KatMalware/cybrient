"""Normalized endpoint inventory.

Turns the raw attack-surface dict (crawler + ffuf + browser + api_inventory +
spec import) into a deduplicated list of typed `Endpoint` records that preserve
HTTP method, parameter names AND their location (query/form/json/path), content
type, status, and discovery source. This is the substrate the applicability
policy (see agent.applicability) reasons over, so the agent can decide *which*
tests fit *which* endpoint instead of firing every payload everywhere.

Deduplication key = (method, path, sorted param (name, location)). Distinct
methods or distinct parameter schemas are kept separate — we never merge a
GET and a POST to the same path, or two different parameter sets.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse, parse_qsl


# Parameter locations we distinguish.
QUERY, FORM, JSON, PATH, HEADER, COOKIE = "query", "form", "json", "path", "header", "cookie"


@dataclass(frozen=True)
class Param:
    name: str
    location: str  # one of QUERY/FORM/JSON/PATH/HEADER/COOKIE


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    path: str = ""
    params: tuple[Param, ...] = ()
    content_type: str = ""
    status: Optional[int] = None
    source: str = "crawler"            # crawler | ffuf | browser | api | spec
    classification: str = ""           # filled in by the classifier (empty = not yet classified)

    def key(self) -> tuple:
        return (
            self.method.upper(),
            self.path or urlparse(self.url).path or "/",
            tuple(sorted((p.name, p.location) for p in self.params)),
        )

    def params_in(self, *locations) -> list[Param]:
        return [p for p in self.params if p.location in locations]


def _norm_path(url: str) -> str:
    try:
        return urlparse(url).path or "/"
    except Exception:
        return "/"


def _full_url(target: str, ref: str) -> str:
    """Resolve a path/URL reference against the target base."""
    if ref.startswith(("http://", "https://")):
        return ref
    return f"{target.rstrip('/')}/{ref.lstrip('/')}"


def build_inventory(surface: dict, target: str) -> list[Endpoint]:
    """Build a deduplicated Endpoint list from the attack-surface summary."""
    by_key: dict[tuple, Endpoint] = {}

    def add(ep: Endpoint):
        # Prefer the richer record on collision (more params / known status).
        existing = by_key.get(ep.key())
        if existing is None:
            by_key[ep.key()] = ep
            return
        if len(ep.params) > len(existing.params) or (ep.status and not existing.status):
            by_key[ep.key()] = ep

    # ---- forms (method + typed params) ----
    for form in surface.get("forms", []) or []:
        if not isinstance(form, dict):
            continue
        action = form.get("action") or target
        method = (form.get("method") or "GET").upper()
        loc = FORM if method == "POST" else QUERY
        params = tuple(
            Param(name=str(p), location=loc)
            for p in (form.get("parameters") or [])
            if p
        )
        add(Endpoint(url=_full_url(target, action), method=method,
                     path=_norm_path(_full_url(target, action)),
                     params=params, source="crawler"))

    # ---- api_inventory (url + query AND request-body params) ----
    # Query params are QUERY-location; captured request-body params (from
    # POST/PUT/PATCH XHRs the browser harvested) are FORM-location, so the
    # injection tools fuzz the right slot on SPA / lesson endpoints.
    for api in surface.get("api_inventory", []) or []:
        if not isinstance(api, dict):
            continue
        url = api.get("url")
        if not url:
            continue
        method = (api.get("method") or "GET").upper()
        params = tuple(
            Param(name=str(p), location=QUERY)
            for p in (api.get("query_parameters") or [])
            if p
        ) + tuple(
            Param(name=str(p), location=FORM)
            for p in (api.get("body_parameters") or [])
            if p
        )
        add(Endpoint(url=url, method=method, path=_norm_path(url),
                     params=params, source="api"))

    # ---- pages with query strings (GET params from crawled URLs) ----
    for page in surface.get("pages", []) or []:
        if not isinstance(page, dict):
            continue
        purl = page.get("url", "")
        if not purl:
            continue
        q = dict(parse_qsl(urlparse(purl).query, keep_blank_values=True))
        params = tuple(Param(name=k, location=QUERY) for k in q)
        add(Endpoint(url=purl, method="GET", path=_norm_path(purl),
                     params=params, status=page.get("status"), source="crawler"))

    # ---- api_endpoints (paths discovered in JS / ffuf) ----
    for ep in surface.get("api_endpoints", []) or []:
        if not isinstance(ep, str):
            continue
        url = _full_url(target, ep)
        add(Endpoint(url=url, method="GET", path=_norm_path(url),
                     params=(), source="ffuf"))

    # ---- bare endpoints (URLs with no known params) ----
    for ep in surface.get("endpoints", []) or []:
        if not isinstance(ep, str):
            continue
        url = _full_url(target, ep)
        q = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
        params = tuple(Param(name=k, location=QUERY) for k in q)
        add(Endpoint(url=url, method="GET", path=_norm_path(url),
                     params=params, source="crawler"))

    return list(by_key.values())
