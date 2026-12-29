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
from payloads import lfi as lfi_payloads
from payloads import payload_db
from tools.http_headers import build_headers


class LFITool:
    """Audit URL parameters for path traversal
    and file inclusion configuration weaknesses.
    Supports GET and POST methods."""

    name = "lfi"

    # Use centralized payload indicators
    UNIX_INDICATORS = lfi_payloads.INDICATORS["unix"]
    WINDOWS_INDICATORS = lfi_payloads.INDICATORS["windows"]
    PHP_WRAPPER_INDICATOR = lfi_payloads.INDICATORS["php_base64"]

    def __init__(self, scope):
        self.scope = scope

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

    async def _send_request(self, client, url, parameter, payload, method="GET", form_data=None):
        """Send GET or POST request with payload injected into parameter."""
        if method == "POST":
            data = dict(form_data) if form_data else {}
            data[parameter] = payload
            response = await client.post(url, data=data)
        else:
            test_url = self._build_url(url, parameter, payload)
            response = await client.get(test_url)
        return response

    async def execute(
        self,
        url: str,
        parameter: str,
        method: str = "GET",
        form_data: dict = None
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

        # Do NOT flip GET→POST when the parameter isn't already valued in the
        # URL — _build_url() adds it, so GET traversal works either way (the old
        # switch POSTed a GET parameter and missed the inclusion). POST is used
        # only when the caller explicitly sets method="POST".

        # Use comprehensive payload datasets
        traversal_canaries = payload_db.augment(
            lfi_payloads.TRAVERSAL, "lfi", self.scope
        )

        # PHP wrapper payloads
        wrapper_canaries = lfi_payloads.PHP_WRAPPERS

        results = []
        lfi_detected = False
        technique = None

        req_headers = build_headers(self.scope)  # browser UA + any learned WAF bypass

        try:
            async with make_client(self.scope, 
                timeout=10,
                follow_redirects=True,
                headers=req_headers
            ) as client:

                # Baseline request
                try:
                    baseline = await self._send_request(
                        client, url, parameter, "cybrient_baseline", method, form_data
                    )
                    baseline_len = len(baseline.text)
                except Exception:
                    baseline_len = 0

                # Test traversal canaries
                for canary in traversal_canaries:
                    try:
                        response = await self._send_request(
                            client, url, parameter, canary, method, form_data
                        )
                        body = response.text

                        unix_hit = any(
                            ind in body
                            for ind in self.UNIX_INDICATORS
                        )
                        win_hit = any(
                            ind in body
                            for ind in self.WINDOWS_INDICATORS
                        )

                        triggered = unix_hit or win_hit

                        results.append({
                            "canary": canary,
                            "status_code": (
                                response.status_code
                            ),
                            "unix_indicators": unix_hit,
                            "win_indicators": win_hit,
                            "triggered": triggered,
                            "response_length": len(body)
                        })

                        if triggered:
                            lfi_detected = True
                            technique = (
                                "path_traversal"
                            )

                    except Exception as exc:
                        results.append({
                            "canary": canary,
                            "error": str(exc)
                        })

                # Test PHP wrappers
                for canary in wrapper_canaries:
                    try:
                        response = await self._send_request(
                            client, url, parameter, canary, method, form_data
                        )
                        body = response.text

                        wrapper_hit = (
                            self.PHP_WRAPPER_INDICATOR
                            in body
                        )

                        # Strong confirmation: actually base64-decode the
                        # response and look for file-content indicators in
                        # the decoded bytes. A merely "base64-looking" body
                        # (hashes, tokens, IDs) is NOT evidence — that was a
                        # false-positive source.
                        decoded_hit = False
                        try:
                            import base64 as _b64
                            stripped = "".join(body.split())
                            if len(stripped) > 32 and len(stripped) % 4 == 0:
                                decoded = _b64.b64decode(
                                    stripped, validate=True
                                ).decode("utf-8", errors="ignore")
                                decoded_hit = any(
                                    ind in decoded
                                    for ind in self.UNIX_INDICATORS
                                )
                        except Exception:
                            decoded_hit = False

                        # Response must also differ from the baseline — a page
                        # that always returns the same body (catch-all/SPA)
                        # cannot be a disclosure.
                        differs_from_baseline = (
                            baseline_len == 0
                            or abs(len(body) - baseline_len) > 20
                        )

                        triggered = (
                            (wrapper_hit or decoded_hit)
                            and differs_from_baseline
                        )

                        results.append({
                            "canary": canary,
                            "status_code": (
                                response.status_code
                            ),
                            "wrapper_indicator": (
                                wrapper_hit
                            ),
                            "decoded_content_hit": decoded_hit,
                            "triggered": triggered
                        })

                        if triggered and not lfi_detected:
                            lfi_detected = True
                            technique = "php_wrapper"

                    except Exception as exc:
                        results.append({
                            "canary": canary,
                            "error": str(exc)
                        })

        except Exception as exc:
            return {
                "success": False,
                "error": str(exc)
            }

        return {
            "success": True,
            "candidate": lfi_detected,
            "validated": lfi_detected,
            "category": "lfi",
            "url": url,
            "parameter": parameter,
            "method": method,
            "technique": technique,
            "tests": results,
            "reason": (
                f"File inclusion detected "
                f"via {technique}"
                if lfi_detected
                else "No file inclusion detected"
            )
        }
