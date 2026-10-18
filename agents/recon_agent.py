"""Upgraded Recon Agent — Concurrent reconnaissance specialist.

Runs crawl, browser, headers, and analyze tools concurrently
and produces a comprehensive attack surface map.
"""

import asyncio
import time
from typing import Any, Optional


class ReconAgent:
    """Specialized agent for initial target reconnaissance.

    Runs all recon tools concurrently and merges results into
    a unified attack surface dictionary.
    """

    def __init__(
        self,
        target: str,
        scope,
        tool_registry,
        llm_provider=None,
        context=None,
        spec_source=None,
    ):
        self.target = target
        self.scope = scope
        self.tool_registry = tool_registry
        self.llm_provider = llm_provider
        self.context = context
        # Optional OpenAPI/Swagger/Postman spec to seed the surface from.
        self.spec_source = spec_source

    # ------------------------------------------------------------------
    # Main entry
    # ------------------------------------------------------------------

    async def run(self) -> dict:
        """Execute all recon tools concurrently and return merged surface."""

        print(f"[*] ReconAgent starting concurrent scan on {self.target}")
        start = time.monotonic()

        crawler = self.tool_registry.get("crawl")
        browser = self.tool_registry.get("browser")
        headers = self.tool_registry.get("headers")
        analyzer = self.tool_registry.get("analyze")
        fingerprinter = self.tool_registry.get("fingerprint")
        subdomainer = self.tool_registry.get("subdomain")

        tasks: dict[str, Any] = {}

        if crawler:
            tasks["crawl"] = crawler.execute(url=self.target)
        if headers:
            tasks["headers"] = headers.execute(url=self.target)
        if browser:
            tasks["browser"] = browser.execute(url=self.target)
        if analyzer:
            tasks["analyze"] = analyzer.execute(url=self.target)
        if fingerprinter:
            tasks["fingerprint"] = fingerprinter.execute(url=self.target)
        if subdomainer:
            tasks["subdomain"] = subdomainer.execute(url=self.target)

        if not tasks:
            return {}

        keys = list(tasks.keys())
        coroutines = list(tasks.values())

        outcomes = await asyncio.gather(*coroutines, return_exceptions=True)

        results: dict[str, Any] = {}
        for key, outcome in zip(keys, outcomes):
            if isinstance(outcome, Exception):
                print(f"[!] Recon/{key} failed: {outcome}")
            else:
                results[key] = outcome
                self._emit_event(f"recon_{key}_complete", {
                    "tool": key,
                    "success": True,
                })

        # Build unified attack surface
        surface = self._merge_surface(results)

        # Seed from an API spec (OpenAPI/Swagger/Postman) if one applies.
        await self._merge_spec(surface)

        # Technology fingerprinting (header/JS heuristics) ...
        surface["technologies"] = self._fingerprint(results)

        # ... enriched by the dedicated fingerprint tool (headers+cookies+body).
        fp_res = results.get("fingerprint")
        if isinstance(fp_res, dict) and fp_res.get("technologies"):
            for tech, detail in fp_res["technologies"].items():
                label = tech + (f" {detail['version']}" if detail.get("version") else "")
                surface["technologies"].setdefault(detail.get("category", "tech"), label)
            surface["technologies_detail"] = fp_res["technologies"]

        # Discovered subdomains (reported only; scanning stays scope-gated).
        sub_res = results.get("subdomain")
        if isinstance(sub_res, dict) and sub_res.get("success"):
            surface["subdomains"] = sub_res.get("subdomains", [])
            surface["subdomain_domain"] = sub_res.get("domain")
            if sub_res.get("subdomains"):
                print(f"[*] ReconAgent: {len(sub_res['subdomains'])} subdomains discovered "
                      f"for {sub_res.get('domain')}")

        elapsed = time.monotonic() - start
        surface["recon_duration"] = round(elapsed, 2)

        print(
            f"[*] ReconAgent finished in {elapsed:.1f}s — "
            f"{len(surface.get('pages', []))} pages, "
            f"{len(surface.get('parameters', []))} params, "
            f"{len(surface.get('forms', []))} forms"
        )

        return surface

    # ------------------------------------------------------------------
    # API spec seeding (OpenAPI / Swagger / Postman)
    # ------------------------------------------------------------------

    @staticmethod
    def _looks_like_spec(target: str) -> bool:
        if not isinstance(target, str):
            return False
        t = target.lower()
        if t.startswith("postman://"):
            return True
        return t.rsplit("?", 1)[0].endswith(
            (".json", ".yaml", ".yml", "openapi.json", "swagger.json")
        )

    async def _merge_spec(self, surface: dict):
        """Import an API spec and fold its endpoints/params into the surface."""
        source = self.spec_source
        if not source and self._looks_like_spec(self.target):
            source = self.target
        if not source:
            return

        tool = self.tool_registry.get("spec_import") if self.tool_registry else None
        try:
            if tool:
                result = await tool.execute(url=source, base_url=self.target
                                            if source != self.target else None)
            else:
                from recon.spec_importer import import_spec
                result = import_spec(source)
        except Exception as e:
            print(f"[!] Spec import failed: {e}")
            return

        if not isinstance(result, dict) or not result.get("success"):
            if isinstance(result, dict) and result.get("error"):
                print(f"[!] Spec import: {result['error']}")
            return

        # Merge lists without duplicates.
        for key in ("endpoints", "parameters", "pages"):
            existing = surface.setdefault(key, [])
            for v in result.get(key, []):
                if v not in existing:
                    existing.append(v)
        surface.setdefault("api_inventory", []).extend(result.get("api_inventory", []))
        surface.setdefault("forms", []).extend(result.get("forms", []))
        surface["spec_source"] = source
        surface["spec_type"] = result.get("source_type")

        print(f"[*] ReconAgent imported {result.get('operation_count', 0)} "
              f"operations from {result.get('source_type')} spec")
        self._emit_event("recon_spec_imported", {
            "source_type": result.get("source_type"),
            "operations": result.get("operation_count", 0),
        })

    # ------------------------------------------------------------------
    # Merge all tool results
    # ------------------------------------------------------------------

    def _merge_surface(self, results: dict) -> dict:
        """Merge results from all recon tools into a unified surface."""

        surface: dict[str, Any] = {
            "pages": [],
            "endpoints": [],
            "parameters": [],
            "forms": [],
            "api_inventory": [],
            "api_endpoints": [],
            "javascript": [],
            "javascript_sources": {},
            "network_requests": [],
            "headers_analysis": {},
            "cookies": [],
        }

        crawl = results.get("crawl", {})
        if isinstance(crawl, dict):
            surface["pages"] = crawl.get("pages", [])
            surface["endpoints"] = crawl.get("endpoints", [])
            surface["parameters"] = crawl.get("parameters", [])
            surface["forms"] = crawl.get("forms", [])
            surface["javascript"] = crawl.get("javascript", [])
            surface["javascript_sources"] = crawl.get("javascript_sources", {})
            surface["api_endpoints"] = crawl.get("api_endpoints", [])

        browser = results.get("browser", {})
        if isinstance(browser, dict):
            # Merge network requests
            surface["network_requests"] = browser.get("network_requests", [])
            # Merge API inventory
            surface["api_inventory"] = browser.get("api_inventory", [])
            # Merge additional JS sources
            extra_js = browser.get("javascript_sources", {})
            if isinstance(extra_js, dict):
                surface["javascript_sources"].update(extra_js)
            # Merge cookies
            surface["cookies"] = browser.get("cookies", [])

        headers_data = results.get("headers", {})
        if isinstance(headers_data, dict):
            surface["headers_analysis"] = headers_data

        analyze_data = results.get("analyze", {})
        if isinstance(analyze_data, dict):
            # Merge any extra endpoints/params discovered
            extra_endpoints = analyze_data.get("endpoints", [])
            if extra_endpoints:
                existing = {e.get("url") for e in surface["endpoints"] if isinstance(e, dict)}
                for ep in extra_endpoints:
                    if isinstance(ep, dict) and ep.get("url") not in existing:
                        surface["endpoints"].append(ep)

            extra_params = analyze_data.get("parameters", [])
            if extra_params:
                surface["parameters"] = list(set(surface["parameters"] + extra_params))

            extra_apis = analyze_data.get("api_inventory", [])
            if extra_apis:
                surface["api_inventory"].extend(extra_apis)

        return surface

    # ------------------------------------------------------------------
    # Technology fingerprinting
    # ------------------------------------------------------------------

    def _fingerprint(self, results: dict) -> dict:
        """Detect technology stack from recon results."""

        techs: dict[str, str] = {}

        headers_data = results.get("headers", {})
        if isinstance(headers_data, dict):
            raw_headers = headers_data.get("headers", {})
            if isinstance(raw_headers, dict):
                server = raw_headers.get("server", raw_headers.get("Server", ""))
                if server:
                    techs["server"] = str(server)

                powered = raw_headers.get(
                    "x-powered-by",
                    raw_headers.get("X-Powered-By", ""),
                )
                if powered:
                    techs["framework"] = str(powered)

        # Detect from JS sources
        js_sources = {}
        for r in results.values():
            if isinstance(r, dict):
                js_sources.update(r.get("javascript_sources", {}))

        js_text = " ".join(str(v) for v in js_sources.values())[:5000]
        js_lower = js_text.lower()

        if "react" in js_lower or "reactdom" in js_lower:
            techs["frontend"] = "React"
        elif "vue" in js_lower:
            techs["frontend"] = "Vue.js"
        elif "angular" in js_lower:
            techs["frontend"] = "Angular"
        elif "jquery" in js_lower:
            techs["frontend"] = "jQuery"

        return techs

    # ------------------------------------------------------------------
    # Event emission
    # ------------------------------------------------------------------

    def _emit_event(self, event_type: str, data: dict | None = None):
        if self.context and hasattr(self.context, "events"):
            self.context.events.append({
                "type": event_type,
                "timestamp": time.time(),
                **(data or {}),
            })
