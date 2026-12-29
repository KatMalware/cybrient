import os
import re
import sys
import time
from urllib.parse import (
    urlparse,
    parse_qsl,
    urlencode,
    urlunparse,
)

from core.safe_http import make_client

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from payloads import cmdi as cmdi_payloads


class CommandInjectionTool:
    """Detect OS command injection vulnerabilities
    using time-based and canary-based techniques.
    Supports both GET and POST request methods."""

    name = "cmdi"

    def __init__(self, scope):
        self.scope = scope
        self.canary = "CYBRIENT_CMDI_CANARY_8X2K"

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

    def _proves_execution(self, body: str, payload: str, canary: str) -> bool:
        """Distinguish real command EXECUTION from harmless reflection.

        The canary payloads are ``echo <canary>`` chained onto the injection
        point. If the shell actually runs them, the response contains the
        canary string *alone* — the ``echo`` keyword and the shell
        metacharacters (``;`` ``|`` ``$(`` `` ` `` …) are consumed by the
        interpreter. If the application merely reflects the parameter (echoing
        user input, an error like ``sh: ; echo CANARY: not found``, etc.), the
        **whole payload text** — including ``echo`` and the metacharacters —
        comes back verbatim.

        So: canary present AND neither the raw payload nor the ``echo <canary>``
        command text present ⇒ executed. Otherwise it is reflection, not a
        vulnerability.
        """
        if not canary or canary not in body:
            return False
        # Full payload reflected verbatim → the input was echoed, not executed.
        if payload and payload in body:
            return False
        # The 'echo <canary>' command text (space or $IFS variant) survived →
        # reflection, not execution.
        if f"echo {canary}" in body or f"echo${{IFS}}{canary}" in body:
            return False
        # Any shell metacharacter immediately before an occurrence of the canary
        # means the surrounding command text was reflected, not run.
        for occ in re.finditer(re.escape(canary), body):
            before = body[max(0, occ.start() - 8):occ.start()]
            if any(ch in before for ch in (";", "|", "&", "`", "$")) or "echo" in before.lower():
                continue
            return True
        return False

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

    # =========================================================
    # EXECUTE
    # =========================================================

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

        # Determine method: if param not in URL query, use POST
        parsed = urlparse(url)
        dict(
            parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        )
        # Do NOT flip GET→POST when the parameter isn't already valued in the
        # URL — _build_url() adds it, so GET injection works either way (the old
        # switch POSTed a GET parameter and missed the injection). POST is used
        # only when the caller explicitly sets method="POST".

        # -------------------------------------------------
        # CANARY-BASED DETECTION
        # -------------------------------------------------

        canary_payloads = cmdi_payloads.canary_payloads(self.canary)

        canary_results = []
        canary_detected = False
        evidence_request = None
        evidence_response = None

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

                for payload in canary_payloads:
                    try:
                        response = await self._send_request(
                            client, url, parameter, payload, method, form_data
                        )
                        body = response.text
                        # Only EXECUTION counts — reflection of the canary is
                        # not a vulnerability (see _proves_execution).
                        executed = self._proves_execution(body, payload, self.canary)
                        reflected_only = (self.canary in body) and not executed

                        canary_results.append({
                            "payload": payload,
                            "status_code": (
                                response.status_code
                            ),
                            "executed": executed,
                            "reflected_only": reflected_only,
                        })

                        if executed:
                            canary_detected = True
                            evidence_request = (
                                f"{method} {url} ({parameter}={payload})"
                            )
                            _i = body.find(self.canary)
                            _snip = body[max(0, _i - 60):_i + len(self.canary) + 60]
                            evidence_response = (
                                f"HTTP {response.status_code}: ...{_snip}... "
                                f"(canary '{self.canary}' present WITHOUT the "
                                f"'echo'/metacharacter wrapper ⇒ shell executed it)"
                            )

                    except Exception as exc:
                        canary_results.append({
                            "payload": payload,
                            "error": str(exc)
                        })

        except Exception as exc:
            return {
                "success": False,
                "error": str(exc)
            }

        # -------------------------------------------------
        # TIME-BASED DETECTION
        # -------------------------------------------------

        time_payloads = cmdi_payloads.TIME_PAYLOADS

        time_results = []
        time_detected = False

        try:
            async with make_client(self.scope, 
                timeout=15,
                follow_redirects=True,
                headers=req_headers
            ) as client:

                # Baseline timing
                start = time.monotonic()
                try:
                    await self._send_request(
                        client, url, parameter, "cybrient_test", method, form_data
                    )
                except Exception:
                    pass
                baseline_time = (
                    time.monotonic() - start
                )

                for payload, threshold in time_payloads:
                    start = time.monotonic()
                    try:
                        await self._send_request(
                            client, url, parameter, payload, method, form_data
                        )
                    except Exception:
                        pass
                    elapsed = (
                        time.monotonic() - start
                    )

                    # A slow baseline (heavy page, latency) must not read as a
                    # delay. Require BOTH: past the absolute threshold AND at
                    # least ~2s slower than the measured baseline, so the extra
                    # time is attributable to the injected sleep, not the app.
                    delayed = (
                        elapsed > threshold
                        and (elapsed - baseline_time) > 2.0
                    )

                    time_results.append({
                        "payload": payload,
                        "elapsed": round(elapsed, 2),
                        "baseline": round(
                            baseline_time, 2
                        ),
                        "delayed": delayed
                    })

                    if delayed:
                        time_detected = True

        except Exception:
            pass

        # -------------------------------------------------
        # RESULT
        # -------------------------------------------------

        candidate = (
            canary_detected or time_detected
        )

        technique = None
        if canary_detected:
            technique = "command_execution"
        elif time_detected:
            technique = "time_based_blind"

        return {
            "success": True,
            "candidate": candidate,
            "validated": canary_detected,
            "category": "cmdi",
            "url": url,
            "parameter": parameter,
            "method": method,
            "technique": technique,
            "canary_tests": canary_results,
            "time_tests": time_results,
            "evidence": {
                "request": evidence_request,
                "response_snippet": evidence_response,
            },
            "reason": (
                "Command execution confirmed (canary executed by shell)"
                if canary_detected
                else (
                    "Time-based blind command injection suspected "
                    "(injected sleep delayed the response vs. baseline)"
                    if time_detected
                    else "No command injection detected"
                )
            )
        }
