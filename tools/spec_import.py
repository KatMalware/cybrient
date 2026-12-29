"""Spec import tool — OpenAPI / Swagger / Postman → attack surface.

Wraps recon.spec_importer in the standard tool interface. The returned dict
carries attack-surface keys (endpoints/parameters/api_inventory/forms/pages),
so AgentState.attack_surface.update() ingests them automatically. Accepts a
local file path, a raw spec string, or an http(s) URL (fetched within scope).
"""
from core.safe_http import make_client

from recon.spec_importer import import_spec


class SpecImportTool:
    name = "spec_import"

    def __init__(self, scope):
        self.scope = scope

    async def _fetch(self, url: str) -> str:
        req_headers = {}
        if getattr(self.scope, "cookie", None):
            req_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie
        async with make_client(self.scope, timeout=15, follow_redirects=True,
                                     headers=req_headers) as client:
            r = await client.get(url)
            return r.text

    async def execute(self, url=None, spec=None, base_url=None, **kwargs):
        source = spec if spec is not None else url
        if not source:
            return {"success": False, "category": "spec_import",
                    "reason": "No spec source provided (pass a path, URL, or raw spec)."}

        # Remote URL → fetch within scope, then parse the body.
        if isinstance(source, str) and source.startswith(("http://", "https://")) \
                and not source.startswith("postman://"):
            if not self.scope.is_allowed(source):
                return {"success": False, "category": "spec_import",
                        "reason": "Spec URL outside scope"}
            try:
                source = await self._fetch(source)
            except Exception as e:
                return {"success": False, "category": "spec_import",
                        "reason": f"Failed to fetch spec: {e}"}

        result = import_spec(source, base_url=base_url)
        result.setdefault("category", "spec_import")
        # Non-finding tool: never a vulnerability candidate itself.
        result["candidate"] = False
        result["validated"] = False
        if result.get("success"):
            result["reason"] = (
                f"Imported {result.get('operation_count', 0)} operations from "
                f"{result.get('source_type', 'spec')} "
                f"({len(result.get('parameters', []))} params, "
                f"{len(result.get('api_inventory', []))} endpoints)"
            )
        return result
