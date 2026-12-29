import os
import sys
import time
import shutil
import asyncio
import tempfile
from urllib.parse import (
    urlparse,
    parse_qsl,
    urlencode,
    urlunparse,
)

from core.safe_http import make_client

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from payloads import blind_sqli as blind_payloads


class BlindSQLiTool:
    """Detect blind SQL injection using boolean-based
    and time-based differential analysis.
    Also integrates SQLMap for deep inferential/blind SQLi detection."""

    name = "blind_sqli"

    # SQLMap binary path — auto-detected at init
    _sqlmap_bin = None

    def __init__(self, scope):
        self.scope = scope
        # Auto-detect sqlmap binary once
        if BlindSQLiTool._sqlmap_bin is None:
            BlindSQLiTool._sqlmap_bin = shutil.which("sqlmap") or ""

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

    # =============================================================
    # SQLMap Integration — Blind/Inferential focused
    # =============================================================

    async def _run_sqlmap_blind(
        self,
        url: str,
        parameter: str,
        timeout: int = 60,
    ) -> dict:
        """Run SQLMap focused on blind/inferential techniques (BT).
        B = Boolean-based blind, T = Time-based blind.
        Returns a dict with sqlmap-specific blind SQLi findings."""

        if not BlindSQLiTool._sqlmap_bin:
            return {"sqlmap_available": False}

        tmp_dir = None
        try:
            tmp_dir = tempfile.mkdtemp(prefix="cybrient_sqlmap_blind_")

            # Build sqlmap command — focused on blind techniques
            # --technique=BT: only Boolean-blind and Time-blind
            # These are the Inferential (Blind) SQLi categories
            cmd = [
                BlindSQLiTool._sqlmap_bin,
                "--batch",           # Non-interactive
                "--technique=BT",    # Boolean-blind + Time-blind only
                "--level=5",         # Maximum level for blind detection
                "--risk=2",          # Moderate risk payloads
                "--threads=3",       # Parallel requests
                "--timeout=10",      # Per-request timeout
                "--retries=1",       # Don't retry failures
                "--output-dir", tmp_dir,
                "--flush-session",   # Fresh scan each time
                "--disable-coloring",
                "--time-sec=5",      # Time-based delay threshold
            ]

            # Add cookie/auth header if scope has one
            if getattr(self.scope, "cookie", None):
                header_name = getattr(
                    self.scope, "auth_header_name", "Cookie"
                )
                if header_name.lower() == "authorization":
                    cmd.extend([
                        "--header",
                        f"Authorization: {self.scope.cookie}"
                    ])
                else:
                    cmd.extend([
                        "--cookie",
                        self.scope.cookie
                    ])

            # GET mode: parameter must be in URL query string
            parsed = urlparse(url)
            query_params = dict(
                parse_qsl(
                    parsed.query,
                    keep_blank_values=True
                )
            )
            if parameter not in query_params:
                query_params[parameter] = "1"
                new_query = urlencode(query_params, doseq=True)
                target_url = urlunparse((
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    parsed.params,
                    new_query,
                    parsed.fragment
                ))
            else:
                target_url = url

            cmd.extend([
                "-u", target_url,
                "-p", parameter,
            ])

            print(
                f"[*] SQLMap (Blind): Running blind scan "
                f"on {url} param={parameter}"
            )

            # Run sqlmap as async subprocess with timeout
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    proc.communicate(), timeout=timeout
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                print(
                    f"[!] SQLMap (Blind): Timed out after {timeout}s"
                )
                return {
                    "sqlmap_available": True,
                    "sqlmap_ran": True,
                    "sqlmap_timed_out": True,
                    "sqlmap_vulnerable": False,
                }

            stdout_text = stdout_bytes.decode(
                "utf-8", errors="replace"
            )

            # Parse sqlmap output for blind SQLi indicators
            sqlmap_result = self._parse_sqlmap_blind_output(
                stdout_text, tmp_dir, url
            )

            return sqlmap_result

        except Exception as exc:
            print(f"[!] SQLMap (Blind): Error running scan: {exc}")
            return {
                "sqlmap_available": True,
                "sqlmap_ran": False,
                "sqlmap_error": str(exc),
                "sqlmap_vulnerable": False,
            }
        finally:
            if tmp_dir and os.path.exists(tmp_dir):
                try:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                except Exception:
                    pass

    def _parse_sqlmap_blind_output(
        self, stdout_text: str, output_dir: str, url: str
    ) -> dict:
        """Parse sqlmap stdout for blind/inferential SQLi results."""

        result = {
            "sqlmap_available": True,
            "sqlmap_ran": True,
            "sqlmap_timed_out": False,
            "sqlmap_vulnerable": False,
            "sqlmap_techniques": [],
            "sqlmap_sqli_types": [],
            "sqlmap_dbms": None,
            "sqlmap_payloads": [],
        }

        stdout_lower = stdout_text.lower()

        # Detect vulnerability from stdout markers
        vuln_markers = [
            "is vulnerable",
            "sqlmap identified the following injection point",
            "type: boolean-based blind",
            "type: time-based blind",
        ]

        for marker in vuln_markers:
            if marker in stdout_lower:
                result["sqlmap_vulnerable"] = True
                break

        # Extract blind techniques
        if "boolean-based blind" in stdout_lower:
            result["sqlmap_techniques"].append("boolean_blind")
        if "time-based blind" in stdout_lower:
            result["sqlmap_techniques"].append("time_blind")

        # Classify SQLi type
        if result["sqlmap_techniques"]:
            result["sqlmap_sqli_types"].append("Inferential (Blind)")

        # Extract DBMS
        for line in stdout_text.splitlines():
            line_stripped = line.strip().lower()
            if line_stripped.startswith("back-end dbms:"):
                dbms_val = line.strip().split(":", 1)[1].strip()
                result["sqlmap_dbms"] = dbms_val
                break

        # Extract payload lines
        for line in stdout_text.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("payload:"):
                payload_val = stripped.split(":", 1)[1].strip()
                if payload_val and len(result["sqlmap_payloads"]) < 5:
                    result["sqlmap_payloads"].append(payload_val)

        # Build summary
        if result["sqlmap_vulnerable"]:
            techs = ", ".join(result["sqlmap_techniques"]) or "unknown"
            dbms = result["sqlmap_dbms"] or "unknown"
            result["sqlmap_summary"] = (
                f"SQLMap confirmed Blind SQL Injection "
                f"(Inferential: {techs} | DBMS: {dbms})"
            )
            print(
                f"[!] SQLMap (Blind): VULNERABLE — "
                f"{result['sqlmap_summary']}"
            )
        else:
            result["sqlmap_summary"] = (
                "SQLMap did not detect blind SQL injection"
            )
            print("[*] SQLMap (Blind): No blind injection detected")

        return result

    # =============================================================
    # Main execute (original logic + SQLMap blind)
    # =============================================================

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
        params = dict(
            parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        )

        if parameter not in params:
            return {
                "success": True,
                "candidate": False,
                "validated": False,
                "url": url,
                "parameter": parameter,
                "reason": "Parameter not in URL"
            }

        original_value = params.get(parameter, "1")
        boolean_results = []
        time_results = []
        boolean_detected = False
        time_detected = False

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        # Suspect = single-shot signal that did not reproduce. Reported as a
        # candidate but NEVER as validated (that was a false-positive source).
        boolean_suspect = False
        time_suspect = False

        try:
            async with make_client(self.scope, 
                timeout=15,
                follow_redirects=True,
                headers=req_headers
            ) as client:

                # -----------------------------------------
                # BASELINE + NATURAL VARIANCE
                # Two identical baseline requests measure how much the page
                # changes on its own (nonces, timestamps, rotating ads). Any
                # "difference" smaller than this natural variance is noise,
                # not injection.
                # -----------------------------------------
                baseline_url = self._build_url(
                    url, parameter, original_value
                )
                baseline_lens = []
                for _ in range(2):
                    try:
                        r = await client.get(baseline_url)
                        baseline_lens.append(len(r.text))
                    except Exception:
                        pass
                baseline_len = baseline_lens[0] if baseline_lens else 0
                natural_variance = (
                    abs(baseline_lens[0] - baseline_lens[1])
                    if len(baseline_lens) == 2 else 0
                )
                tolerance = max(50, natural_variance * 2 + 10)

                # -----------------------------------------
                # BOOLEAN-BASED BLIND SQLI
                # TRUE must match the baseline, FALSE must diverge from TRUE
                # by more than the tolerance, and the pair must REPEAT. A
                # single-shot length diff on a dynamic page is the #1 source
                # of blind-SQLi false positives.
                # -----------------------------------------
                for true_raw, false_raw in blind_payloads.BOOLEAN_PAIRS[:2]:
                    if boolean_detected:
                        break

                    true_canary = true_raw.replace(
                        "1'", f"{original_value}'"
                    )
                    false_canary = false_raw.replace(
                        "1'", f"{original_value}'"
                    )
                    true_url = self._build_url(
                        url, parameter, true_canary
                    )
                    false_url = self._build_url(
                        url, parameter, false_canary
                    )

                    if not (self.scope.is_allowed(true_url)
                            and self.scope.is_allowed(false_url)):
                        continue

                    async def _fetch(u):
                        try:
                            resp = await client.get(u)
                            return len(resp.text), resp.status_code
                        except Exception:
                            return 0, 0

                    true_len, true_status = await _fetch(true_url)
                    false_len, false_status = await _fetch(false_url)
                    len_diff = abs(true_len - false_len)

                    # First pass: TRUE ≈ baseline, FALSE diverges from TRUE.
                    first_pass = (
                        true_len > 0
                        and false_len > 0
                        and abs(true_len - baseline_len) <= tolerance
                        and len_diff > tolerance
                    )

                    confirmed = False
                    if first_pass:
                        # Confirmation pass: the differential must reproduce
                        # with stable lengths (dynamic content won't repeat).
                        true_len2, _ = await _fetch(true_url)
                        false_len2, _ = await _fetch(false_url)
                        confirmed = (
                            abs(true_len2 - true_len) <= tolerance
                            and abs(false_len2 - false_len) <= tolerance
                            and abs(true_len2 - false_len2) > tolerance
                        )

                    if first_pass and not confirmed:
                        boolean_suspect = True

                    boolean_results.append({
                        "true_condition": true_canary,
                        "false_condition": false_canary,
                        "true_length": true_len,
                        "false_length": false_len,
                        "length_difference": len_diff,
                        "true_status": true_status,
                        "false_status": false_status,
                        "confirmed": confirmed,
                        "detected": confirmed
                    })

                    if confirmed:
                        boolean_detected = True

                # -----------------------------------------
                # TIME-BASED BLIND SQLI
                # Uses each payload's own sleep threshold from the dataset
                # (previously ignored — a hardcoded 2.5s) and requires the
                # delay to REPEAT on a confirmation request. A one-off slow
                # response (GC pause, network jitter, tarpit) is not proof.
                # -----------------------------------------

                # Baseline timing: 2 samples, take the MINIMUM (least
                # congested estimate of the true round-trip).
                base_times = []
                for _ in range(2):
                    t0 = time.monotonic()
                    try:
                        await client.get(baseline_url)
                    except Exception:
                        pass
                    base_times.append(time.monotonic() - t0)
                baseline_time = min(base_times) if base_times else 0.0

                time_canaries = []
                for db_name, payloads in blind_payloads.TIME_BASED.items():
                    for payload_str, threshold in payloads:
                        final = payload_str.replace(
                            "1'", f"{original_value}'"
                        )
                        time_canaries.append((final, db_name, threshold))

                for canary, db_type, threshold in time_canaries:
                    if time_detected:
                        break
                    test_url = self._build_url(
                        url, parameter, canary
                    )

                    if not self.scope.is_allowed(
                        test_url
                    ):
                        continue

                    start = time.monotonic()
                    try:
                        await client.get(test_url)
                    except Exception:
                        pass
                    elapsed = time.monotonic() - start

                    delayed = (
                        elapsed > threshold
                        and elapsed > baseline_time + threshold * 0.8
                    )

                    confirmed = False
                    if delayed:
                        # Confirmation: the SAME payload must delay again.
                        start = time.monotonic()
                        try:
                            await client.get(test_url)
                        except Exception:
                            pass
                        elapsed2 = time.monotonic() - start
                        confirmed = (
                            elapsed2 > threshold
                            and elapsed2 > baseline_time + threshold * 0.8
                        )

                    if delayed and not confirmed:
                        time_suspect = True

                    time_results.append({
                        "canary": canary[:40] + "...",
                        "database": db_type,
                        "elapsed": round(elapsed, 2),
                        "baseline": round(
                            baseline_time, 2
                        ),
                        "threshold": threshold,
                        "confirmed": confirmed,
                        "delayed": delayed
                    })

                    if confirmed:
                        time_detected = True

        except Exception as exc:
            return {
                "success": False,
                "error": str(exc)
            }

        # ── SQLMap blind scan ──
        sqlmap_result = {}
        try:
            sqlmap_result = await self._run_sqlmap_blind(
                url, parameter
            )
        except Exception as sqlmap_exc:
            print(f"[!] SQLMap (Blind) integration error: {sqlmap_exc}")
            sqlmap_result = {
                "sqlmap_available": bool(BlindSQLiTool._sqlmap_bin),
                "sqlmap_ran": False,
                "sqlmap_error": str(sqlmap_exc),
                "sqlmap_vulnerable": False,
            }

        # Merge: if SQLMap found blind vuln but our scanner didn't
        sqlmap_vuln = sqlmap_result.get("sqlmap_vulnerable", False)

        # Confirmed signals: a differential that REPRODUCED (or sqlmap, which
        # does its own confirmation internally). Suspect signals are reported
        # as candidates only — never validated.
        candidate = (
            boolean_detected or time_detected
            or boolean_suspect or time_suspect
            or sqlmap_vuln
        )

        technique = None
        if boolean_detected:
            technique = "boolean_based"
        elif time_detected:
            technique = "time_based"
        elif sqlmap_vuln:
            sqlmap_techs = sqlmap_result.get("sqlmap_techniques", [])
            if sqlmap_techs:
                technique = f"sqlmap_{sqlmap_techs[0]}"
            else:
                technique = "sqlmap_blind_detected"
        elif boolean_suspect:
            technique = "boolean_based (unconfirmed)"
        elif time_suspect:
            technique = "time_based (unconfirmed)"

        # Validated ONLY on a reproduced differential or sqlmap confirmation.
        validated = boolean_detected or time_detected or sqlmap_vuln

        return {
            "success": True,
            "candidate": candidate,
            "validated": validated,
            "category": "blind_sqli",
            "url": url,
            "parameter": parameter,
            "technique": technique,
            "boolean_tests": boolean_results,
            "time_tests": time_results,
            "reason": (
                f"Blind SQL injection detected "
                f"via {technique}"
                if candidate
                else "No blind SQL injection detected"
            ),
            # SQLMap blind-specific results
            "sqlmap": sqlmap_result,
        }

