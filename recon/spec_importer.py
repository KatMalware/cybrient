"""API specification importer.

Turns an OpenAPI 3.x / Swagger 2.0 spec or a Postman v2.x collection into the
same attack-surface shape the recon tools emit, so every documented endpoint
and parameter gets fed straight into the scanner — no crawling required.

Output dict keys (all optional, merged into AttackSurface.update):
    source_type, base_url, pages, endpoints, parameters,
    api_inventory [{url, method, query_parameters, body_parameters}],
    forms [{action, method, parameters}], operation_count

Accepts a file path, a raw spec string, or an already-parsed dict. YAML specs
need PyYAML (declared dependency); JSON works with no extra deps.
"""
from __future__ import annotations

import json
import os
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover - yaml is a declared dep
    yaml = None

BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# Path-template placeholders ({id}, :id) get a concrete value so tools can hit it.
_SAMPLE_PATH_VALUE = "1"


# ----------------------------------------------------------------------
# Loading / dispatch
# ----------------------------------------------------------------------

def _load(source: Any) -> Any:
    """Return a parsed dict from a path, raw text, or dict."""
    if isinstance(source, dict):
        return source
    if not isinstance(source, str):
        raise ValueError("spec source must be a path, string, or dict")

    text = source
    # Treat it as a file path if it exists on disk.
    if os.path.exists(source) and os.path.isfile(source):
        with open(source, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()

    text = text.strip()
    if not text:
        raise ValueError("empty spec source")

    # JSON first (fast, dependency-free), then YAML.
    try:
        return json.loads(text)
    except Exception:
        pass
    if yaml is not None:
        return yaml.safe_load(text)
    raise ValueError("spec is not JSON and PyYAML is unavailable for YAML parsing")


def detect_type(spec: dict) -> str:
    if not isinstance(spec, dict):
        return "unknown"
    if "swagger" in spec and str(spec["swagger"]).startswith("2"):
        return "swagger"
    if "openapi" in spec and str(spec["openapi"]).startswith("3"):
        return "openapi"
    info = spec.get("info", {})
    schema = str(info.get("schema", "")) if isinstance(info, dict) else ""
    if "item" in spec or "getpostman.com/json/collection" in schema or "postman" in schema.lower():
        return "postman"
    # Fall back on structural hints.
    if "paths" in spec:
        return "openapi" if "openapi" in spec else "swagger"
    return "unknown"


def import_spec(source: Any, base_url: Optional[str] = None) -> dict:
    """Parse any supported spec and return an attack-surface fragment."""
    if isinstance(source, str) and source.startswith("postman://"):
        return {
            "success": False,
            "source_type": "postman",
            "error": ("Remote 'postman://<uuid>' requires the Postman API; "
                      "export the collection to a .json file and pass that path."),
        }
    try:
        spec = _load(source)
    except Exception as e:
        return {"success": False, "error": f"Failed to load spec: {e}"}

    kind = detect_type(spec)
    try:
        if kind in ("openapi", "swagger"):
            surface = parse_openapi(spec, base_url)
        elif kind == "postman":
            surface = parse_postman(spec, base_url)
        else:
            return {"success": False, "error": "Unrecognized spec format "
                    "(expected OpenAPI 3.x, Swagger 2.0, or Postman v2.x)"}
    except Exception as e:
        return {"success": False, "error": f"Failed to parse {kind} spec: {e}"}

    surface["success"] = True
    surface["source_type"] = kind
    return surface


# ----------------------------------------------------------------------
# Shared surface assembly
# ----------------------------------------------------------------------

def _new_surface() -> dict:
    return {
        "base_url": "",
        "pages": [],
        "endpoints": [],
        "parameters": [],
        "api_inventory": [],
        "forms": [],
        "operation_count": 0,
    }


def _fill_path_params(path: str) -> str:
    """Replace {id} / :id template segments with a concrete sample value."""
    out = []
    for seg in path.split("/"):
        if seg.startswith("{") and seg.endswith("}"):
            out.append(_SAMPLE_PATH_VALUE)
        elif seg.startswith(":") and len(seg) > 1:
            out.append(_SAMPLE_PATH_VALUE)
        else:
            out.append(seg)
    return "/".join(out)


def _add_operation(surface: dict, url: str, method: str,
                   query_params: list, body_params: list):
    method = (method or "GET").upper()
    surface["endpoints"].append(url)
    surface["operation_count"] += 1

    for p in query_params + body_params:
        if p and p not in surface["parameters"]:
            surface["parameters"].append(p)

    surface["api_inventory"].append({
        "url": url,
        "method": method,
        "query_parameters": query_params,
        "body_parameters": body_params,
    })

    # Body-bearing operations double as "forms" so param-tools test the body.
    if method in BODY_METHODS and (body_params or query_params):
        surface["forms"].append({
            "action": url,
            "method": method,
            "parameters": list(dict.fromkeys(query_params + body_params)),
        })
    # GET endpoints with query params are useful as pages too.
    if url not in surface["pages"]:
        surface["pages"].append(url)


# ----------------------------------------------------------------------
# OpenAPI 3.x / Swagger 2.0
# ----------------------------------------------------------------------

def _openapi_base(spec: dict, base_hint: Optional[str]) -> str:
    # OpenAPI v3: servers[].url
    servers = spec.get("servers")
    if isinstance(servers, list) and servers:
        u = servers[0].get("url", "") if isinstance(servers[0], dict) else ""
        if u and "://" in u:
            return u.rstrip("/")
        if u and base_hint:
            return urljoin(base_hint, u).rstrip("/")
    # Swagger v2: schemes + host + basePath
    host = spec.get("host")
    if host:
        schemes = spec.get("schemes") or ["https"]
        scheme = "https" if "https" in schemes else schemes[0]
        base_path = spec.get("basePath", "") or ""
        return f"{scheme}://{host}{base_path}".rstrip("/")
    return (base_hint or "").rstrip("/")


def _schema_properties(schema: dict, components: dict, depth: int = 0) -> list:
    """Collect top-level property names from a (possibly $ref'd) schema."""
    if not isinstance(schema, dict) or depth > 5:
        return []
    ref = schema.get("$ref")
    if ref and isinstance(ref, str) and ref.startswith("#/"):
        # Resolve both v3 (#/components/schemas/X) and v2 (#/definitions/X).
        resolved = _resolve_ref(ref, components)
        return _schema_properties(resolved, components, depth + 1) if resolved else []
    props = schema.get("properties")
    if isinstance(props, dict):
        return list(props.keys())
    # allOf / oneOf / anyOf composition
    for comb in ("allOf", "oneOf", "anyOf"):
        if isinstance(schema.get(comb), list):
            names: list = []
            for sub in schema[comb]:
                names.extend(_schema_properties(sub, components, depth + 1))
            return names
    return []


def _resolve_ref(ref: str, components: dict) -> Optional[dict]:
    """Resolve #/components/schemas/X (v3) or #/definitions/X (v2)."""
    parts = ref.lstrip("#/").split("/")
    schemas = components.get("schemas", {})
    definitions = components.get("definitions", {})
    if parts[:2] == ["components", "schemas"] and len(parts) >= 3:
        return schemas.get(parts[2])
    if parts[:1] == ["definitions"] and len(parts) >= 2:
        return definitions.get(parts[1])
    return None


def parse_openapi(spec: dict, base_hint: Optional[str] = None) -> dict:
    surface = _new_surface()
    base = _openapi_base(spec, base_hint)
    surface["base_url"] = base

    components = spec.get("components", {}) or {}
    # Fold v2 definitions in so _resolve_ref can see both.
    components = {
        "schemas": components.get("schemas", {}),
        "definitions": spec.get("definitions", {}),
    }

    paths = spec.get("paths", {}) or {}
    for raw_path, item in paths.items():
        if not isinstance(item, dict):
            continue
        # Path-level params apply to every operation.
        shared = item.get("parameters", []) if isinstance(item.get("parameters"), list) else []
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head"):
                continue
            if not isinstance(op, dict):
                continue

            concrete = _fill_path_params(raw_path)
            url = (base + concrete) if base else concrete

            query_params: list = []
            body_params: list = []

            for p in shared + (op.get("parameters", []) or []):
                if not isinstance(p, dict):
                    continue
                loc = p.get("in")
                name = p.get("name")
                if not name:
                    continue
                if loc in ("query", "formData"):
                    query_params.append(name) if loc == "query" else body_params.append(name)
                elif loc == "body":  # swagger v2 body param → schema props
                    body_params.extend(_schema_properties(p.get("schema", {}), components))

            # OpenAPI v3 requestBody
            rb = op.get("requestBody")
            if isinstance(rb, dict):
                content = rb.get("content", {})
                if isinstance(content, dict):
                    for _ctype, media in content.items():
                        if isinstance(media, dict):
                            body_params.extend(_schema_properties(media.get("schema", {}), components))

            query_params = list(dict.fromkeys(query_params))
            body_params = list(dict.fromkeys(body_params))
            _add_operation(surface, url, method, query_params, body_params)

    _dedupe(surface)
    return surface


# ----------------------------------------------------------------------
# Postman v2.x
# ----------------------------------------------------------------------

def _postman_vars(spec: dict) -> dict:
    out = {}
    for v in spec.get("variable", []) or []:
        if isinstance(v, dict) and v.get("key"):
            out[v["key"]] = v.get("value", "")
    return out


def _apply_vars(text: str, variables: dict) -> str:
    if not text:
        return text
    for k, val in variables.items():
        text = text.replace("{{" + k + "}}", str(val))
    return text


def _postman_url(url_field: Any, variables: dict) -> tuple[str, list]:
    """Return (url, query_param_names) from a Postman request url field."""
    if isinstance(url_field, str):
        raw = _apply_vars(url_field, variables)
        parsed = urlparse(raw)
        qs = [kv.split("=", 1)[0] for kv in parsed.query.split("&") if kv]
        base = raw.split("?", 1)[0]
        return base, qs
    if isinstance(url_field, dict):
        raw = url_field.get("raw", "")
        raw = _apply_vars(raw, variables)
        base = raw.split("?", 1)[0] if raw else ""
        if not base:
            host = url_field.get("host", [])
            host = ".".join(host) if isinstance(host, list) else str(host)
            path = url_field.get("path", [])
            path = "/".join(str(p) for p in path) if isinstance(path, list) else str(path)
            proto = url_field.get("protocol", "https")
            base = _apply_vars(f"{proto}://{host}/{path}", variables)
        query = [q.get("key") for q in (url_field.get("query") or [])
                 if isinstance(q, dict) and q.get("key")]
        return base, query
    return "", []


def _postman_body_params(body: Any) -> list:
    if not isinstance(body, dict):
        return []
    mode = body.get("mode")
    if mode == "urlencoded":
        return [p.get("key") for p in body.get("urlencoded", []) if isinstance(p, dict) and p.get("key")]
    if mode == "formdata":
        return [p.get("key") for p in body.get("formdata", []) if isinstance(p, dict) and p.get("key")]
    if mode == "raw":
        raw = body.get("raw", "")
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return list(parsed.keys())
        except Exception:
            return []
    return []


def parse_postman(spec: dict, base_hint: Optional[str] = None) -> dict:
    surface = _new_surface()
    variables = _postman_vars(spec)
    if base_hint:
        surface["base_url"] = base_hint.rstrip("/")

    def walk(items):
        for it in items or []:
            if not isinstance(it, dict):
                continue
            if isinstance(it.get("item"), list):  # folder
                walk(it["item"])
                continue
            req = it.get("request")
            if not isinstance(req, dict):
                continue
            method = req.get("method", "GET")
            url, query_params = _postman_url(req.get("url"), variables)
            body_params = _postman_body_params(req.get("body"))
            if not url:
                continue
            _add_operation(surface, url, method,
                           list(dict.fromkeys(query_params)),
                           list(dict.fromkeys(body_params)))

    walk(spec.get("item", []))
    if not surface["base_url"] and surface["endpoints"]:
        p = urlparse(surface["endpoints"][0])
        surface["base_url"] = f"{p.scheme}://{p.netloc}"
    _dedupe(surface)
    return surface


def _dedupe(surface: dict):
    surface["endpoints"] = list(dict.fromkeys(surface["endpoints"]))
    surface["pages"] = list(dict.fromkeys(surface["pages"]))
    surface["parameters"] = list(dict.fromkeys(surface["parameters"]))
