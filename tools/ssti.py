import os
import sys
from urllib.parse import (
    urlparse,
    parse_qsl,
    urlencode,
    urlunparse,
)

from core.safe_http import make_client

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from payloads import ssti as ssti_payloads


class SSTITool:
    """Detect Server-Side Template Injection using
    math expression canaries and engine fingerprinting."""

    name = "ssti"

    def __init__(self, scope):
        self.scope = scope

    # =========================================================
    # HELPERS
    # =========================================================

    def _build_url(
        self, url: str, parameter: str, value: str
    ) -> str:

        parsed = urlparse(url)
        params = dict(
            parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        )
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

    # =========================================================
    # EXECUTE
    # =========================================================

    async def execute(
        self,
        url: str,
        parameter: str
    ):
        if not self.scope.is_allowed(url):
            return {
                "success": False,
                "error": "URL outside scope"
            }

        parsed = urlparse(url)
        dict(
            parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        )

        # The parameter need not already be present in the URL — _build_url()
        # adds it, so SSTI is tested on a GET parameter whether or not a value
        # was supplied. (Bailing out here was a false-negative source that the
        # accuracy benchmark caught.)

        # -------------------------------------------------
        # CANARY TESTS
        # -------------------------------------------------

        canaries = ssti_payloads.CANARIES

        results = []
        detected_engines = []
        candidate = False

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        try:
            async with make_client(self.scope, 
                timeout=10,
                follow_redirects=True,
                headers=req_headers
            ) as client:

                # Baseline (benign value): the expected string must appear ONLY
                # after injection, not already in the page. Without this, short
                # canary expecteds like "class"/"os"/"6" match generic words in
                # a catch-all SPA's index.html → false "SSTI detected" (critical).
                # On a catch-all SPA the injected body == baseline, so nothing is
                # "newly appearing" and the FP dies; a real 49-from-{{7*7}} that
                # wasn't in baseline still triggers.
                baseline_body = ""
                try:
                    _bl = await client.get(self._build_url(url, parameter, "cybx1baseline"))
                    baseline_body = _bl.text
                except Exception:
                    baseline_body = ""

                for canary in canaries:
                    test_url = self._build_url(
                        url,
                        parameter,
                        canary["payload"]
                    )

                    if not self.scope.is_allowed(
                        test_url
                    ):
                        continue

                    try:
                        response = await client.get(
                            test_url
                        )

                        body = response.text
                        expected = canary["expected"]
                        # Differential: the computed value must appear AFTER
                        # injection but NOT already be in the baseline response.
                        computed = (expected in body) and (expected not in baseline_body)

                        # Check payload is NOT literally
                        # present (would mean no rendering)
                        literal = (
                            canary["payload"] in body
                        )

                        triggered = (
                            computed and not literal
                        )

                        results.append({
                            "payload": canary["payload"],
                            "expected": expected,
                            "computed_found": computed,
                            "literal_found": literal,
                            "triggered": triggered,
                            "engines": canary["engines"],
                            "status_code": (
                                response.status_code
                            )
                        })

                        if triggered:
                            candidate = True
                            detected_engines.extend(
                                canary["engines"]
                            )

                    except Exception as exc:
                        results.append({
                            "payload": canary["payload"],
                            "error": str(exc)
                        })

        except Exception as exc:
            return {
                "success": False,
                "error": str(exc)
            }

        # Deduplicate engines
        detected_engines = list(
            set(detected_engines)
        )

        return {
            "success": True,
            "candidate": candidate,
            "validated": candidate,
            "category": "ssti",
            "url": url,
            "parameter": parameter,
            "engine": (
                detected_engines[0]
                if detected_engines
                else None
            ),
            "detected_engines": detected_engines,
            "tests": results,
            "reason": (
                f"SSTI detected — likely "
                f"{', '.join(detected_engines)}"
                if candidate
                else "No template injection detected"
            )
        }
