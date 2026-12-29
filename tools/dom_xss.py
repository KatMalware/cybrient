"""DOM-Based XSS Detection Tool.

Performs static analysis on JavaScript bundles to find:
- Dangerous sinks (innerHTML, document.write, eval, etc.)
- Tainted sources (location.hash, location.search, etc.)
- Source-to-sink data flow heuristics
"""

import re
from urllib.parse import urljoin

from core.safe_http import make_client


class DomXSSTool:
    """Detect potential DOM-based XSS via static JS analysis."""

    name = "dom_xss"

    # Dangerous DOM sinks that can execute or render untrusted content
    SINKS = [
        # Direct DOM manipulation
        (r'\.innerHTML\s*=', "innerHTML assignment"),
        (r'\.outerHTML\s*=', "outerHTML assignment"),
        (r'document\.write\s*\(', "document.write()"),
        (r'document\.writeln\s*\(', "document.writeln()"),

        # JavaScript execution sinks
        (r'eval\s*\(', "eval()"),
        (r'setTimeout\s*\(\s*["\']', "setTimeout(string)"),
        (r'setInterval\s*\(\s*["\']', "setInterval(string)"),
        (r'new\s+Function\s*\(', "new Function()"),

        # jQuery / framework sinks
        (r'\$\s*\(\s*["\']<', "jQuery HTML injection"),
        (r'\.html\s*\(', "jQuery .html()"),
        (r'\.append\s*\(\s*["\']<', "jQuery .append() with HTML"),

        # Angular-specific
        (r'bypassSecurityTrustHtml', "Angular bypassSecurityTrustHtml"),
        (r'bypassSecurityTrustScript', "Angular bypassSecurityTrustScript"),
        (r'bypassSecurityTrustUrl', "Angular bypassSecurityTrustUrl"),
        (r'\[innerHTML\]', "Angular [innerHTML] binding"),

        # React-specific
        (r'dangerouslySetInnerHTML', "React dangerouslySetInnerHTML"),

        # URL-based sinks
        (r'location\s*=', "location assignment"),
        (r'location\.href\s*=', "location.href assignment"),
        (r'window\.open\s*\(', "window.open()"),
    ]

    # Tainted input sources that attackers can control
    SOURCES = [
        (r'location\.hash', "location.hash"),
        (r'location\.search', "location.search"),
        (r'location\.href', "location.href (read)"),
        (r'location\.pathname', "location.pathname"),
        (r'document\.referrer', "document.referrer"),
        (r'document\.URL', "document.URL"),
        (r'document\.documentURI', "document.documentURI"),
        (r'document\.cookie', "document.cookie"),
        (r'window\.name', "window.name"),
        (r'window\.postMessage', "postMessage handler"),
        (r'addEventListener\s*\(\s*["\']message', "message event listener"),
        (r'URLSearchParams', "URLSearchParams"),
        (r'\.getParameter\s*\(', "getParameter()"),
    ]

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url: str, javascript_sources: list = None):
        """Analyze JavaScript sources for DOM XSS patterns.

        Args:
            url: Base URL of the application
            javascript_sources: Optional list of JS source URLs to analyze.
                              If empty, discovers them from the page.

        Returns:
            dict with success, candidate, validated, category, findings, reason
        """
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        js_urls = list(javascript_sources or [])
        sink_findings = []
        source_findings = []
        flow_findings = []
        analyzed_scripts = 0

        try:
            async with make_client(self.scope, 
                timeout=15,
                follow_redirects=True,
                headers=req_headers,
            ) as client:

                # If no JS sources provided, discover from the page
                if not js_urls:
                    js_urls = await self._discover_js_sources(client, url)

                # Analyze each JS source
                for js_url in js_urls[:10]:  # Cap at 10 scripts
                    try:
                        full_url = js_url if js_url.startswith("http") else urljoin(url + "/", js_url)
                        res = await client.get(full_url)
                        if res.status_code != 200:
                            continue

                        content = res.text
                        if len(content) < 50:  # Skip trivially small files
                            continue

                        analyzed_scripts += 1

                        # Find sinks
                        for pattern, sink_name in self.SINKS:
                            matches = list(re.finditer(pattern, content))
                            for match in matches[:3]:  # Cap matches per pattern
                                start = max(0, match.start() - 60)
                                end = min(len(content), match.end() + 60)
                                context = content[start:end].strip()
                                # Clean up context for readability
                                context = re.sub(r'\s+', ' ', context)

                                sink_findings.append({
                                    "script": js_url.split("/")[-1][:50],
                                    "sink": sink_name,
                                    "context": context[:150],
                                    "offset": match.start(),
                                })

                        # Find sources
                        for pattern, source_name in self.SOURCES:
                            matches = list(re.finditer(pattern, content))
                            for match in matches[:3]:
                                start = max(0, match.start() - 60)
                                end = min(len(content), match.end() + 60)
                                context = content[start:end].strip()
                                context = re.sub(r'\s+', ' ', context)

                                source_findings.append({
                                    "script": js_url.split("/")[-1][:50],
                                    "source": source_name,
                                    "context": context[:150],
                                    "offset": match.start(),
                                })

                        # Heuristic flow analysis: source and sink in same
                        # function block (within 500 chars of each other)
                        flow_findings.extend(
                            self._find_flows(content, js_url)
                        )

                    except Exception:
                        continue

        except Exception as exc:
            return {"success": False, "error": str(exc)}

        candidate = len(flow_findings) > 0 or (
            len(sink_findings) > 0 and len(source_findings) > 0
        )

        # Deduplicate flow findings
        seen_flows = set()
        unique_flows = []
        for f in flow_findings:
            key = (f["source"], f["sink"])
            if key not in seen_flows:
                seen_flows.add(key)
                unique_flows.append(f)

        return {
            "success": True,
            "candidate": candidate,
            "validated": len(unique_flows) > 0,
            "category": "dom_xss",
            "url": url,
            "scripts_analyzed": analyzed_scripts,
            "sinks_found": len(sink_findings),
            "sources_found": len(source_findings),
            "flows_found": len(unique_flows),
            "top_sinks": sink_findings[:10],
            "top_sources": source_findings[:10],
            "flows": unique_flows[:10],
            "reason": (
                f"DOM XSS risk: {len(unique_flows)} source→sink flows, "
                f"{len(sink_findings)} sinks, {len(source_findings)} sources "
                f"across {analyzed_scripts} scripts"
                if candidate
                else f"No DOM XSS patterns detected in {analyzed_scripts} scripts"
            ),
        }

    async def _discover_js_sources(self, client, url):
        """Discover JavaScript source URLs from an HTML page."""
        js_urls = []
        try:
            res = await client.get(url)
            if res.status_code == 200:
                # Find <script src="..."> tags
                scripts = re.findall(
                    r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']',
                    res.text,
                    re.IGNORECASE,
                )
                for src in scripts:
                    if src.startswith("http"):
                        js_urls.append(src)
                    else:
                        js_urls.append(urljoin(url + "/", src))
        except Exception:
            pass
        return js_urls

    def _find_flows(self, content, js_url):
        """Find potential source-to-sink data flows using proximity heuristics."""
        flows = []
        WINDOW = 500  # characters proximity window

        source_matches = []
        for pattern, source_name in self.SOURCES:
            for match in re.finditer(pattern, content):
                source_matches.append((match.start(), source_name))

        sink_matches = []
        for pattern, sink_name in self.SINKS:
            for match in re.finditer(pattern, content):
                sink_matches.append((match.start(), sink_name))

        # Check for sources that appear near sinks
        for s_offset, s_name in source_matches:
            for k_offset, k_name in sink_matches:
                distance = abs(k_offset - s_offset)
                if distance < WINDOW and s_offset < k_offset:
                    # Source appears before sink within the window
                    start = min(s_offset, k_offset)
                    end = max(s_offset, k_offset) + 50
                    snippet = content[start:end]
                    snippet = re.sub(r'\s+', ' ', snippet)[:200]

                    flows.append({
                        "script": js_url.split("/")[-1][:50],
                        "source": s_name,
                        "sink": k_name,
                        "distance": distance,
                        "snippet": snippet,
                    })

        return flows[:5]  # Cap per script
