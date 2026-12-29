import os
import sys
from urllib.parse import (
    urlparse,
    parse_qsl,
    urlencode,
    urlunparse,
)

import re
from core.safe_http import make_client

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from payloads import xss as xss_payloads
from payloads import payload_db
from tools.http_headers import build_headers


class XSSTool:

    name = "xss"

    def __init__(self, scope):
        self.scope = scope

        self.canaries = {
            "plain": "CYBRIENT_XSS_PLAIN_7F3A",
            "quote": "CYBRIENT_XSS_QUOTE_7F3A",
            "angle": "CYBRIENT_XSS_ANGLE_7F3A",
            "script": "CYBRIENT_XSS_SCRIPT_7F3A",
        }

    # =========================================================
    # Helpers
    # =========================================================

    def _build_url(self, url, parameter, value):
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        params[parameter] = value
        query = urlencode(params, doseq=True)
        return urlunparse((
            parsed.scheme, parsed.netloc, parsed.path,
            parsed.params, query, parsed.fragment
        ))

    def _context_analysis(self, body, canary):
        result = {
            "html_text": False,
            "html_attribute": False,
            "script_context": False,
            "event_handler": False,
            "json_value": False,
        }
        if canary not in body:
            return result

        result["html_text"] = True

        attribute_pattern = (
            rf'''[a-zA-Z0-9_-]+\s*=\s*["'][^"']*'''
            rf'''{re.escape(canary)}[^"']*["']'''
        )
        if re.search(attribute_pattern, body, re.IGNORECASE):
            result["html_attribute"] = True

        script_pattern = (
            rf"<script[^>]*>.*?"
            rf"{re.escape(canary)}.*?"
            rf"</script>"
        )
        if re.search(script_pattern, body, re.IGNORECASE | re.DOTALL):
            result["script_context"] = True

        event_pattern = (
            rf'''on[a-z]+\s*=\s*["'][^"']*'''
            rf'''{re.escape(canary)}[^"']*["']'''
        )
        if re.search(event_pattern, body, re.IGNORECASE):
            result["event_handler"] = True

        json_pattern = (
            rf'''["'][^"']*["']\s*:\s*["'][^"']*'''
            rf'''{re.escape(canary)}[^"']*["']'''
        )
        if re.search(json_pattern, body, re.IGNORECASE):
            result["json_value"] = True

        return result

    def _executable_reflection(self, body, payload, content_type):
        """Decide whether `payload` reflects in a context a browser would
        actually EXECUTE as markup/script — the difference between a real
        reflected-XSS and a harmless echo.

        Returns True only when ALL hold:
          * the response is served as HTML (not JSON/plain-text/etc.), and
          * the payload is present *literally* (so entity-encoded reflections
            like ``&lt;script&gt;`` are correctly rejected), and
          * at least one occurrence sits OUTSIDE an inert container
            (``<textarea>``/``<title>``/HTML comment), where the browser would
            parse it rather than render it as text.

        Reflection in JSON, in plain text, entity-encoded, or only inside an
        inert container is NOT proof of XSS and must not validate a finding.
        """
        ct = (content_type or "").lower()
        if "html" not in ct:
            return False
        if not payload or payload not in body:
            return False
        # The payload must carry tag markup that survived UNENCODED. A payload
        # with no HTML-significant characters (e.g. "javascript:alert(1)")
        # reflecting verbatim is inert text, not execution — and an app that
        # entity-encodes "<"/">" turns "<script>" into "&lt;script&gt;", which
        # fails the literal `payload in body` check above. Requiring "<"…">"
        # confirms real tag injection and is the conservative, low-FP signal;
        # attribute/event breakouts are surfaced as *suspected* via the canary
        # context path instead of being auto-confirmed here.
        if "<" not in payload or ">" not in payload:
            return False

        lowered = body.lower()
        for match in re.finditer(re.escape(payload), body):
            idx = match.start()
            prefix = lowered[:idx]
            # Inert iff the nearest unclosed opener before the payload is one of
            # these containers (open tag seen more recently than its closer).
            if prefix.rfind("<textarea") > prefix.rfind("</textarea>"):
                continue
            if prefix.rfind("<title") > prefix.rfind("</title>"):
                continue
            if prefix.rfind("<!--") > prefix.rfind("-->"):
                continue
            # This occurrence is in a live parsing context.
            return True
        return False

    def _dom_sink_scan(self, javascript_sources):
        sinks = {
            "innerHTML": False, "outerHTML": False,
            "insertAdjacentHTML": False, "document.write": False,
            "eval": False, "setTimeout_string": False,
            "setInterval_string": False,
        }
        source_hits = {}
        for source in javascript_sources:
            if not isinstance(source, str):
                continue
            hits = []
            patterns = {
                "innerHTML": r"\.innerHTML\b",
                "outerHTML": r"\.outerHTML\b",
                "insertAdjacentHTML": r"\.insertAdjacentHTML\b",
                "document.write": r"document\.write\b",
                "eval": r"\beval\s*\(",
                "setTimeout_string": r"setTimeout\s*\(",
                "setInterval_string": r"setInterval\s*\(",
            }
            for name, pattern in patterns.items():
                if re.search(pattern, source, re.IGNORECASE):
                    sinks[name] = True
                    hits.append(name)
            if hits:
                source_hits[source] = hits
        return {"sink_signals": sinks, "sources": source_hits}

    # =========================================================
    # Main
    # =========================================================

    async def execute(self, url, parameter, javascript_sources=None,
                      method="GET", form_data=None):

        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        # NOTE: do NOT flip GET→POST just because the parameter isn't already
        # valued in the URL. _build_url() adds the parameter to the query, so a
        # GET test works whether or not it was present. The old auto-switch made
        # the tool POST a GET parameter's value to a GET endpoint, so nothing
        # reflected → a false negative on textbook reflected XSS. POST is used
        # only when the caller explicitly asks (method="POST").

        # ── Phase 1: Canary reflection test ──
        tests = []
        for test_name, canary in self.canaries.items():
            if method == "POST":
                tests.append({"type": test_name, "url": url, "canary": canary, "method": "POST"})
            else:
                test_url = self._build_url(url, parameter, canary)
                tests.append({"type": test_name, "url": test_url, "canary": canary, "method": "GET"})

        results = []
        req_headers = build_headers(self.scope)  # browser UA + any learned WAF bypass

        try:
            async with make_client(self.scope, 
                timeout=10, follow_redirects=True, headers=req_headers
            ) as client:
                for test in tests:
                    test_url = test["url"]
                    if not self.scope.is_allowed(test_url):
                        results.append({"type": test["type"], "reflected": False, "error": "Outside scope"})
                        continue
                    try:
                        if test["method"] == "POST":
                            data = dict(form_data) if form_data else {}
                            data[parameter] = test["canary"]
                            response = await client.post(test_url, data=data)
                        else:
                            response = await client.get(test_url)
                        body = response.text
                        context = self._context_analysis(body, test["canary"])
                        results.append({
                            "type": test["type"],
                            "url": test_url,
                            "status_code": response.status_code,
                            "content_type": response.headers.get("content-type", ""),
                            "reflected": test["canary"] in body,
                            "context": context,
                        })
                    except Exception as exc:
                        results.append({"type": test["type"], "reflected": False, "error": str(exc)})
        except Exception as exc:
            return {"success": False, "candidate": True, "validated": False,
                    "category": "xss", "url": url, "parameter": parameter, "error": str(exc)}

        reflected_tests = [item for item in results if item.get("reflected")]
        contexts = {"html_text": False, "html_attribute": False,
                     "script_context": False, "event_handler": False, "json_value": False}
        for item in reflected_tests:
            for key in contexts:
                if item.get("context", {}).get(key):
                    contexts[key] = True

        dom_result = self._dom_sink_scan(javascript_sources or [])
        dom_candidate = any(dom_result["sink_signals"].values())
        # `validated` means CONFIRMED — i.e. an executable payload reflected
        # (set in Phase 2 below). Mere canary reflection into a context is only
        # a *suspected* signal and is reported via `reflection`/`contexts`, not
        # by flipping `validated` (that was a false-positive source).
        validated = False

        # ── Phase 2: Real payload validation using comprehensive dataset ──
        # A payload only validates when it reflects in a browser-EXECUTABLE
        # context (see _executable_reflection) — a raw substring match is NOT
        # proof (it fires on JSON echoes and inert reflections). We also capture
        # the exact request/response evidence so the finding is reproducible.
        payload_validated = False
        successful_payload = None
        evidence_request = None
        evidence_response = None
        should_test_payloads = (
            reflected_tests
            or parameter.lower() in ("q", "search", "query", "term", "s", "keyword", "name", "comment", "message", "text", "input", "username")
        )

        if should_test_payloads:
            # Use comprehensive payload list from dataset
            all_payloads = payload_db.augment(
                xss_payloads.ALL_PAYLOADS, "xss", self.scope
            )
            try:
                async with make_client(self.scope, 
                    timeout=10, follow_redirects=True, headers=req_headers
                ) as payload_client:
                    for xss_payload in all_payloads:
                        try:
                            if method == "POST":
                                pdata = dict(form_data) if form_data else {}
                                pdata[parameter] = xss_payload
                                p_response = await payload_client.post(url, data=pdata)
                                req_repr = f"POST {url} ({parameter}={xss_payload})"
                            else:
                                p_test_url = self._build_url(url, parameter, xss_payload)
                                p_response = await payload_client.get(p_test_url)
                                req_repr = f"GET {p_test_url}"
                            p_body = p_response.text
                            p_ct = p_response.headers.get("content-type", "")
                            if self._executable_reflection(p_body, xss_payload, p_ct):
                                payload_validated = True
                                successful_payload = xss_payload
                                evidence_request = req_repr
                                # Redacted snippet around the reflection point.
                                _i = p_body.find(xss_payload)
                                _snip = p_body[max(0, _i - 80):_i + len(xss_payload) + 80]
                                evidence_response = (
                                    f"HTTP {p_response.status_code} "
                                    f"content-type={p_ct}\n...{_snip}..."
                                )
                                break
                        except Exception:
                            continue
            except Exception:
                pass

        if payload_validated:
            validated = True

        return {
            "success": True,
            "candidate": True,
            "validated": validated,
            "category": "xss",
            "url": url,
            "parameter": parameter,
            "tests": results,
            "reflection": {
                "any_reflected": bool(reflected_tests),
                "html_text": contexts["html_text"],
                "html_attribute": contexts["html_attribute"],
                "script_context": contexts["script_context"],
                "event_handler": contexts["event_handler"],
                "json_value": contexts["json_value"],
            },
            "dom": {
                "candidate": dom_candidate,
                "signals": dom_result["sink_signals"],
                "sources": dom_result["sources"],
            },
            "stored_candidate": {
                "status": "not_tested",
                "reason": "Stored XSS requires a state-changing workflow and a later read-back check."
            },
            "evidence": {
                "parameter": parameter,
                "reflected_tests": len(reflected_tests),
                "contexts": contexts,
                "dom_candidate": dom_candidate,
                "payload_validated": payload_validated,
                "successful_payload": successful_payload,
                "request": evidence_request,
                "response_snippet": evidence_response,
            },
            "reason": (
                "XSS-related reflection or DOM signals identified"
                if (reflected_tests or dom_candidate)
                else "No XSS reflection detected"
            )
        }
