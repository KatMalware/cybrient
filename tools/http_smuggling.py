from urllib.parse import urlparse

import httpx
from core.safe_http import make_client


class HTTPSmugglingTool:
    """Detect HTTP request smuggling misconfigurations
    by analyzing server behavior with ambiguous
    Content-Length and Transfer-Encoding headers."""

    name = "http_smuggling"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url: str):
        if not self.scope.is_allowed(url):
            return {
                "success": False,
                "error": "URL outside scope"
            }

        results = []
        smuggling_detected = False
        technique = None

        urlparse(url)

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        # -------------------------------------------------
        # TEST 1: CL.TE Detection
        # Send Content-Length that covers full body,
        # but Transfer-Encoding chunked with 0 terminator
        # early. If front-end uses CL and back-end uses TE,
        # the response behavior will differ.
        # -------------------------------------------------

        try:
            async with make_client(self.scope, 
                timeout=10,
                follow_redirects=False,
                headers=req_headers
            ) as client:

                # Normal baseline POST
                try:
                    baseline = await client.post(
                        url,
                        content="x=1",
                        headers={
                            "Content-Type":
                            "application/x-www-form-urlencoded"
                        }
                    )
                    baseline_status = (
                        baseline.status_code
                    )
                    baseline_len = len(baseline.text)
                except Exception:
                    baseline_status = 0
                    baseline_len = 0

                # CL.TE probe: conflicting headers
                clte_body = "0\r\n\r\n"
                try:
                    clte_resp = await client.post(
                        url,
                        content=clte_body,
                        headers={
                            "Content-Length": str(
                                len(clte_body)
                            ),
                            "Transfer-Encoding":
                            "chunked",
                            "Content-Type":
                            "application/x-www-form-urlencoded"
                        }
                    )
                    clte_status = clte_resp.status_code
                    clte_len = len(clte_resp.text)

                    # Behavioral analysis
                    clte_diff = (
                        clte_status != baseline_status
                        or abs(
                            clte_len - baseline_len
                        ) > 100
                    )

                    results.append({
                        "technique": "CL.TE",
                        "baseline_status": (
                            baseline_status
                        ),
                        "probe_status": clte_status,
                        "baseline_length": baseline_len,
                        "probe_length": clte_len,
                        "behavioral_diff": clte_diff,
                    })

                    if (
                        clte_diff
                        and clte_status not in [400, 403]
                    ):
                        smuggling_detected = True
                        technique = "CL.TE"

                except httpx.ReadTimeout:
                    # Timeout can indicate smuggling
                    results.append({
                        "technique": "CL.TE",
                        "timeout": True,
                        "behavioral_diff": True
                    })
                    smuggling_detected = True
                    technique = "CL.TE"
                except Exception as exc:
                    results.append({
                        "technique": "CL.TE",
                        "error": str(exc)
                    })

                # TE.CL probe
                tecl_body = "1\r\nZ\r\n0\r\n\r\n"
                try:
                    tecl_resp = await client.post(
                        url,
                        content=tecl_body,
                        headers={
                            "Content-Length": "4",
                            "Transfer-Encoding":
                            "chunked",
                            "Content-Type":
                            "application/x-www-form-urlencoded"
                        }
                    )
                    tecl_status = tecl_resp.status_code
                    tecl_len = len(tecl_resp.text)

                    tecl_diff = (
                        tecl_status != baseline_status
                        or abs(
                            tecl_len - baseline_len
                        ) > 100
                    )

                    results.append({
                        "technique": "TE.CL",
                        "baseline_status": (
                            baseline_status
                        ),
                        "probe_status": tecl_status,
                        "baseline_length": baseline_len,
                        "probe_length": tecl_len,
                        "behavioral_diff": tecl_diff,
                    })

                    if (
                        tecl_diff
                        and tecl_status not in [400, 403]
                        and not smuggling_detected
                    ):
                        smuggling_detected = True
                        technique = "TE.CL"

                except httpx.ReadTimeout:
                    results.append({
                        "technique": "TE.CL",
                        "timeout": True,
                        "behavioral_diff": True
                    })
                    if not smuggling_detected:
                        smuggling_detected = True
                        technique = "TE.CL"
                except Exception as exc:
                    results.append({
                        "technique": "TE.CL",
                        "error": str(exc)
                    })

        except Exception as exc:
            return {
                "success": False,
                "error": str(exc)
            }

        # -------------------------------------------------
        # TEST 2: Transfer-Encoding obfuscation
        # -------------------------------------------------

        te_variants = [
            "Transfer-Encoding: chunked",
            "Transfer-Encoding: x]chunked",
            "Transfer-Encoding: chunked\r\n"
            "Transfer-Encoding: x",
        ]

        try:
            async with make_client(self.scope, 
                timeout=8,
                follow_redirects=False,
                headers=req_headers
            ) as client:

                for te_header in te_variants:
                    try:
                        te_resp = await client.post(
                            url,
                            content="0\r\n\r\n",
                            headers={
                                "Transfer-Encoding":
                                te_header.split(": ")[1]
                                if ": " in te_header
                                else "chunked",
                                "Content-Type":
                                "application/"
                                "x-www-form-urlencoded"
                            }
                        )

                        results.append({
                            "technique": "TE_obfuscation",
                            "variant": te_header[:30],
                            "status_code": (
                                te_resp.status_code
                            ),
                            "accepted": (
                                te_resp.status_code
                                not in [400, 501]
                            )
                        })

                    except Exception:
                        pass

        except Exception:
            pass

        return {
            "success": True,
            "candidate": smuggling_detected,
            "validated": smuggling_detected,
            "category": "http_smuggling",
            "url": url,
            "technique": technique,
            "tests": results,
            "reason": (
                f"HTTP smuggling detected "
                f"via {technique}"
                if smuggling_detected
                else "No HTTP smuggling detected"
            )
        }
