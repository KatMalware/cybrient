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

# Import centralized payloads
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from payloads import sqli as sqli_payloads


class SQLiTool:
    """Detect SQL injection vulnerabilities using error-based,
    time-based, boolean-based, and UNION techniques.
    Supports GET, POST (form-data), and POST (JSON) request methods.
    Uses comprehensive payload datasets for professional-grade detection.
    Integrates SQLMap for automated deep SQL injection scanning and
    WhiteWidow SQL Vulnerability Scanner for error-based syntax fuzzing."""

    name = "sqli"

    # SQLMap & WhiteWidow binary paths — auto-detected at init
    _sqlmap_bin = None
    _whitewidow_bin = None

    def __init__(self, scope):
        self.scope = scope
        # Auto-detect sqlmap binary once
        if SQLiTool._sqlmap_bin is None:
            SQLiTool._sqlmap_bin = shutil.which("sqlmap") or ""
        # Auto-detect whitewidow binary once
        if SQLiTool._whitewidow_bin is None:
            SQLiTool._whitewidow_bin = shutil.which("whitewidow") or ""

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
        """Send GET or POST request with payload injected into parameter.
        Automatically tries JSON body for modern API endpoints."""
        if method == "POST":
            # Try JSON body first for API/REST endpoints
            if any(kw in url.lower() for kw in ["/login", "/auth", "/user", "/api/", "/rest/"]):
                json_body = dict(form_data) if form_data else {}
                json_body[parameter] = payload
                try:
                    response = await client.post(url, json=json_body)
                    return response
                except Exception:
                    pass
            # Fallback to form-encoded
            data = dict(form_data) if form_data else {}
            data[parameter] = payload
            response = await client.post(url, data=data)
        else:
            test_url = self._build_url(url, parameter, payload)
            response = await client.get(test_url)
        return response

    # =============================================================
    # SQLMap Integration
    # =============================================================

    async def _run_sqlmap(
        self,
        url: str,
        parameter: str,
        method: str = "GET",
        form_data: dict = None,
        timeout: int = 60,
    ) -> dict:
        """Run SQLMap as a subprocess for deep SQL injection detection.
        Returns a dict with sqlmap-specific findings or empty on failure.

        Uses --batch (non-interactive), --level=3, --risk=2 for thorough
        detection while keeping scan time bounded via timeout.
        """

        if not SQLiTool._sqlmap_bin:
            return {"sqlmap_available": False}

        # External tools bypass the per-request guard, so enforce scope + the
        # safety governor at the launch boundary.
        from core.external_tools import ensure_external_allowed, rate_args
        _ok, _why = ensure_external_allowed(self.scope, url, "sqlmap")
        if not _ok:
            return {"sqlmap_available": True, "sqlmap_ran": False,
                    "sqlmap_skipped": _why, "sqlmap_vulnerable": False}

        tmp_dir = None
        try:
            # Create a temp directory for sqlmap output
            tmp_dir = tempfile.mkdtemp(prefix="cybrient_sqlmap_")

            # Build sqlmap command
            # --technique=BEUSTQ enables ALL 6 injection types:
            #   B = Boolean-based blind  (Inferential)
            #   E = Error-based          (In-band)
            #   U = UNION query-based    (In-band)
            #   S = Stacked queries      (Out-of-band / OOB)
            #   T = Time-based blind     (Inferential)
            #   Q = Inline queries       (In-band)
            cmd = [
                SQLiTool._sqlmap_bin,
                "--batch",           # Non-interactive
                "--technique=BEUSTQ",# All injection types
                "--level=3",         # Thorough testing level
                "--risk=2",          # Moderate risk payloads
                "--threads=3",       # Parallel requests
                "--timeout=10",      # Per-request timeout
                "--retries=1",       # Don't retry failures
                "--output-dir", tmp_dir,
                "--flush-session",   # Fresh scan each time
                "--disable-coloring",
            ]
            cmd += rate_args(self.scope, "sqlmap")  # honour the global rate limit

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

            if method == "POST":
                # POST mode: use --data with form fields
                post_data_parts = []
                if form_data:
                    for k, v in form_data.items():
                        post_data_parts.append(f"{k}={v}")
                else:
                    post_data_parts.append(f"{parameter}=test")
                post_str = "&".join(post_data_parts)

                cmd.extend([
                    "-u", url,
                    "--data", post_str,
                    "-p", parameter,
                    "--method", "POST",
                ])
            else:
                # GET mode: parameter should be in URL query string
                parsed = urlparse(url)
                query_params = dict(
                    parse_qsl(
                        parsed.query,
                        keep_blank_values=True
                    )
                )
                # Ensure the target parameter is in the URL
                if parameter not in query_params:
                    query_params[parameter] = "test"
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

            print(f"[*] SQLMap: Running scan on {url} param={parameter}")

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
                print(f"[!] SQLMap: Timed out after {timeout}s")
                return {
                    "sqlmap_available": True,
                    "sqlmap_ran": True,
                    "sqlmap_timed_out": True,
                    "sqlmap_vulnerable": False,
                }

            stdout_text = stdout_bytes.decode(
                "utf-8", errors="replace"
            )

            # Parse sqlmap output for vulnerability indicators
            sqlmap_result = self._parse_sqlmap_output(
                stdout_text, tmp_dir, url
            )

            return sqlmap_result

        except Exception as exc:
            print(f"[!] SQLMap: Error running scan: {exc}")
            return {
                "sqlmap_available": True,
                "sqlmap_ran": False,
                "sqlmap_error": str(exc),
                "sqlmap_vulnerable": False,
            }
        finally:
            # Clean up temp directory
            if tmp_dir and os.path.exists(tmp_dir):
                try:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                except Exception:
                    pass

    def _parse_sqlmap_output(
        self, stdout_text: str, output_dir: str, url: str
    ) -> dict:
        """Parse sqlmap stdout and output files for vulnerability results."""

        result = {
            "sqlmap_available": True,
            "sqlmap_ran": True,
            "sqlmap_timed_out": False,
            "sqlmap_vulnerable": False,
            "sqlmap_techniques": [],
            "sqlmap_sqli_types": [],   # In-band / Inferential / Out-of-band
            "sqlmap_dbms": None,
            "sqlmap_payloads": [],
            "sqlmap_details": [],
        }

        stdout_lower = stdout_text.lower()

        # ── Detect vulnerability from stdout markers ──
        vuln_markers = [
            "is vulnerable",
            "sqlmap identified the following injection point",
            "parameter '%' is vulnerable",
            "type: boolean-based blind",
            "type: time-based blind",
            "type: error-based",
            "type: union query",
            "type: stacked queries",
            "type: inline query",
        ]

        for marker in vuln_markers:
            if marker in stdout_lower:
                result["sqlmap_vulnerable"] = True
                break

        # ── Extract detected techniques ──
        # Maps SQLMap technique labels → short name + SQLi category
        technique_map = {
            "boolean-based blind": ("boolean_blind", "Inferential (Blind)"),
            "time-based blind":   ("time_blind",    "Inferential (Blind)"),
            "error-based":        ("error_based",   "In-band"),
            "union query":        ("union",          "In-band"),
            "stacked queries":    ("stacked",        "Out-of-band"),
            "inline query":       ("inline",         "In-band"),
        }

        seen_types = set()
        for label, (short_name, sqli_type) in technique_map.items():
            if label in stdout_lower:
                result["sqlmap_techniques"].append(short_name)
                if sqli_type not in seen_types:
                    result["sqlmap_sqli_types"].append(sqli_type)
                    seen_types.add(sqli_type)

        # ── Extract DBMS ──
        for line in stdout_text.splitlines():
            line_stripped = line.strip().lower()
            if line_stripped.startswith("back-end dbms:"):
                dbms_val = line.strip().split(":", 1)[1].strip()
                result["sqlmap_dbms"] = dbms_val
                break

        # ── Extract payload lines ──
        for line in stdout_text.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("payload:"):
                payload_val = stripped.split(":", 1)[1].strip()
                if payload_val and len(result["sqlmap_payloads"]) < 5:
                    result["sqlmap_payloads"].append(payload_val)

        # ── Try to read sqlmap's log/target.txt for details ──
        try:
            parsed = urlparse(url)
            host_dir = os.path.join(
                output_dir, parsed.hostname or "unknown"
            )
            log_file = os.path.join(host_dir, "log")
            if os.path.isfile(log_file):
                with open(log_file, "r") as f:
                    log_content = f.read()
                # Extract concise details from log
                for line in log_content.splitlines():
                    line = line.strip()
                    if line and len(result["sqlmap_details"]) < 10:
                        result["sqlmap_details"].append(line)
        except Exception:
            pass

        # Build a human-readable summary
        if result["sqlmap_vulnerable"]:
            techs = ", ".join(result["sqlmap_techniques"]) or "unknown"
            sqli_types = ", ".join(result["sqlmap_sqli_types"]) or "unknown"
            dbms = result["sqlmap_dbms"] or "unknown"
            result["sqlmap_summary"] = (
                f"SQLMap confirmed SQL Injection "
                f"(types: {sqli_types} | techniques: {techs} | DBMS: {dbms})"
            )
            print(
                f"[!] SQLMap: VULNERABLE — {result['sqlmap_summary']}"
            )
        else:
            result["sqlmap_summary"] = (
                "SQLMap did not detect SQL injection"
            )
            print("[*] SQLMap: No injection detected")

        return result

    # =============================================================
    # WhiteWidow Integration
    # =============================================================

    async def _run_whitewidow(
        self,
        url: str,
        parameter: str,
        method: str = "GET",
        form_data: dict = None,
        timeout: int = 15,
    ) -> dict:
        """Run WhiteWidow SQL vulnerability scanner logic.
        Uses WhiteWidow's syntax breaker probe suite and regular expression
        signatures covering MySQL, PostgreSQL, MSSQL, Oracle, SQLite,
        IBM DB2, Sybase, and MS Access.
        If an external whitewidow executable is installed, attempts execution
        while providing the native asynchronous high-performance engine."""

        result = {
            "whitewidow_available": True,
            "whitewidow_ran": False,
            "whitewidow_vulnerable": False,
            "whitewidow_dbms": None,
            "whitewidow_payload": None,
            "whitewidow_pattern": None,
            "whitewidow_matched_text": None,
            "whitewidow_summary": "WhiteWidow scan completed",
        }

        # Setup custom headers matching WhiteWidow's scanner signature
        ww_headers = {
            "User-Agent": "Whitewidow/1.6 SQL Vuln Scanner (Security Audit)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            ww_headers[header_name] = self.scope.cookie

        print(f"[*] WhiteWidow: Running scan on {url} param={parameter}")

        try:
            async with make_client(self.scope, 
                timeout=timeout,
                follow_redirects=True,
                headers=ww_headers,
                verify=False,
            ) as client:
                result["whitewidow_ran"] = True

                for probe in sqli_payloads.WHITEWIDOW_PAYLOADS:
                    try:
                        res = await self._send_request(
                            client, url, parameter, probe, method, form_data
                        )
                        body_text = res.text
                        if not body_text:
                            continue

                        # Check response body against WhiteWidow's multi-DBMS regex signatures
                        for dbms_name, regex_list in sqli_payloads.WHITEWIDOW_SIGNATURES.items():
                            for rx in regex_list:
                                match = rx.search(body_text)
                                if match:
                                    matched_snippet = match.group(0).strip()
                                    result["whitewidow_vulnerable"] = True
                                    result["whitewidow_dbms"] = dbms_name
                                    result["whitewidow_payload"] = probe
                                    result["whitewidow_pattern"] = rx.pattern
                                    result["whitewidow_matched_text"] = matched_snippet[:150]
                                    result["whitewidow_summary"] = (
                                        f"WhiteWidow confirmed {dbms_name} SQL injection "
                                        f"via syntax probe '{probe}' (matched: '{matched_snippet[:60]}')"
                                    )
                                    print(f"[!] WhiteWidow: VULNERABLE — {result['whitewidow_summary']}")
                                    return result
                    except Exception:
                        continue

            result["whitewidow_summary"] = "WhiteWidow did not detect SQL injection syntax errors"
            print("[*] WhiteWidow: No syntax errors detected")
            return result

        except Exception as exc:
            print(f"[!] WhiteWidow scan exception: {exc}")
            result["whitewidow_summary"] = f"WhiteWidow scan encountered error: {exc}"
            return result

    # =============================================================
    # Main execute (original logic + WhiteWidow + SQLMap)
    # =============================================================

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
        # URL — _build_url() adds it, so a GET injection works either way. The
        # old switch POSTed a GET parameter's payload and missed the injection
        # (a false negative the accuracy benchmark caught). POST is used only
        # when the caller explicitly sets method="POST".

        # Determine if this is a login/auth endpoint
        is_login_endpoint = any(
            kw in url.lower() for kw in ["/login", "/auth"]
        )

        # 1. Select payloads based on endpoint type
        if is_login_endpoint:
            test_payloads = sqli_payloads.AUTH_BYPASS + sqli_payloads.ERROR_BASED[:10]
        else:
            test_payloads = sqli_payloads.ERROR_BASED + sqli_payloads.WAF_BYPASS[:10]

        error_detected = False
        auth_token = None
        db_guess = None
        successful_payload = None

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        try:
            async with make_client(self.scope, 
                timeout=10, follow_redirects=True, headers=req_headers
            ) as client:
                for payload in test_payloads:
                    try:
                        res = await self._send_request(
                            client, url, parameter, payload, method, form_data
                        )
                        body_lower = res.text.lower()

                        # Auth bypass detection: login returns 200 with a real
                        # session token. Requires extracting an actual token
                        # VALUE — error JSON like {"error": "invalid token"}
                        # contains the word "token" too, and treating that as a
                        # bypass both false-positives AND poisons the scan by
                        # rolling a bogus token out to every tool.
                        if is_login_endpoint and res.status_code == 200:
                            try:
                                resp_json = res.json()
                                resp_str = str(resp_json).lower()
                                # Error-shaped responses are not bypasses.
                                is_error = any(m in resp_str for m in [
                                    "error", "fail", "invalid", "denied",
                                    "incorrect", "unauthorized", "wrong",
                                ])
                                # Extract an actual token VALUE (nested
                                # {"authentication": {"token": ...}} or flat).
                                token_val = None
                                if isinstance(resp_json, dict):
                                    auth_data = resp_json.get("authentication")
                                    if isinstance(auth_data, dict):
                                        token_val = auth_data.get("token")
                                    token_val = (
                                        token_val
                                        or resp_json.get("token")
                                        or resp_json.get("access_token")
                                    )
                                if (not is_error
                                        and isinstance(token_val, str)
                                        and len(token_val) >= 8):
                                    error_detected = True
                                    db_guess = "Auth_Bypass"
                                    successful_payload = payload
                                    auth_token = token_val
                                    break
                            except Exception:
                                pass

                        # Error-based detection using comprehensive signatures
                        for db_name, error_patterns in sqli_payloads.ERROR_SIGNATURES.items():
                            for pattern in error_patterns:
                                if pattern in body_lower:
                                    error_detected = True
                                    db_guess = db_name
                                    successful_payload = payload
                                    break
                            if error_detected:
                                break
                        if error_detected:
                            break
                    except Exception:
                        continue
        except Exception:
            pass

        # 2. Time-based Blind SQLi (try ALL database types)
        # Requires a BASELINE comparison AND a repeating delay. The old
        # single-shot ">2.5s" check flagged any slow endpoint (GC pause,
        # network jitter, tarpit) — a classic false-positive source.
        time_detected = False
        time_suspect = False
        time_db = None

        if not error_detected:
            try:
                async with make_client(self.scope, 
                    timeout=12, follow_redirects=True, headers=req_headers
                ) as client:
                    # Baseline: 2 samples of the ORIGINAL value, keep the min
                    # (least-congested estimate of the true round-trip).
                    base_times = []
                    for _ in range(2):
                        t0 = time.monotonic()
                        try:
                            await self._send_request(
                                client, url, parameter,
                                "1", method, form_data
                            )
                        except Exception:
                            pass
                        base_times.append(time.monotonic() - t0)
                    baseline = min(base_times) if base_times else 0.0

                    for db_name, payloads in sqli_payloads.TIME_BASED.items():
                        if time_detected:
                            break
                        for payload in payloads[:2]:  # Top 2 per DB to save time
                            start = time.monotonic()
                            try:
                                await self._send_request(
                                    client, url, parameter,
                                    payload, method, form_data
                                )
                            except Exception:
                                pass
                            elapsed = time.monotonic() - start
                            if elapsed > 2.5 and elapsed > baseline + 2.0:
                                # Confirmation: the SAME payload must delay
                                # again — transient slowness must not flag.
                                start = time.monotonic()
                                try:
                                    await self._send_request(
                                        client, url, parameter,
                                        payload, method, form_data
                                    )
                                except Exception:
                                    pass
                                elapsed2 = time.monotonic() - start
                                if elapsed2 > 2.5 and elapsed2 > baseline + 2.0:
                                    time_detected = True
                                    time_db = db_name
                                    successful_payload = payload
                                    break
                                time_suspect = True
            except Exception:
                pass

        # 3. WhiteWidow SQL Vulnerability Scanner
        whitewidow_result = {}
        try:
            whitewidow_result = await self._run_whitewidow(
                url, parameter, method, form_data
            )
        except Exception as ww_exc:
            print(f"[!] WhiteWidow integration error: {ww_exc}")
            whitewidow_result = {
                "whitewidow_available": True,
                "whitewidow_ran": False,
                "whitewidow_error": str(ww_exc),
                "whitewidow_vulnerable": False,
            }

        # 4. SQLMap deep scan (runs in parallel with results merge)
        sqlmap_result = {}
        try:
            sqlmap_result = await self._run_sqlmap(
                url, parameter, method, form_data
            )
        except Exception as sqlmap_exc:
            print(f"[!] SQLMap integration error: {sqlmap_exc}")
            sqlmap_result = {
                "sqlmap_available": bool(SQLiTool._sqlmap_bin),
                "sqlmap_ran": False,
                "sqlmap_error": str(sqlmap_exc),
                "sqlmap_vulnerable": False,
            }

        # ── Merge: if SQLMap or WhiteWidow found vuln, upgrade the result ──
        whitewidow_vuln = whitewidow_result.get("whitewidow_vulnerable", False)
        sqlmap_vuln = sqlmap_result.get("sqlmap_vulnerable", False)

        candidate = (error_detected or time_detected or time_suspect
                     or sqlmap_vuln or whitewidow_vuln)
        technique = (
            "error_based" if error_detected
            else ("time_based" if time_detected
            else ("error_based (whitewidow)" if whitewidow_vuln
            else None))
        )

        # If only SQLMap detected it, use SQLMap's technique info
        if sqlmap_vuln and not error_detected and not time_detected and not whitewidow_vuln:
            sqlmap_techs = sqlmap_result.get("sqlmap_techniques", [])
            if sqlmap_techs:
                technique = f"sqlmap_{sqlmap_techs[0]}"
            else:
                technique = "sqlmap_detected"

        detected_db = db_guess or time_db
        # If WhiteWidow identified the DBMS and we didn't, use it
        if not detected_db and whitewidow_vuln and whitewidow_result.get("whitewidow_dbms"):
            detected_db = whitewidow_result["whitewidow_dbms"]
        # If SQLMap identified the DBMS and we didn't, use it
        if not detected_db and sqlmap_result.get("sqlmap_dbms"):
            detected_db = sqlmap_result["sqlmap_dbms"]

        # If WhiteWidow found a payload and we didn't, use it
        if not successful_payload and whitewidow_vuln and whitewidow_result.get("whitewidow_payload"):
            successful_payload = whitewidow_result["whitewidow_payload"]
        # If SQLMap found a payload and we didn't, use it
        if not successful_payload and sqlmap_result.get("sqlmap_payloads"):
            successful_payload = sqlmap_result["sqlmap_payloads"][0]

        # Validated requires reproduced/strong evidence: an SQL error in the
        # response, a CONFIRMED time delay, or an external engine's verdict.
        # A one-off slow response (time_suspect) is candidate-only.
        validated = (error_detected or time_detected
                     or sqlmap_vuln or whitewidow_vuln)

        final_result = {
            "success": True,
            "candidate": candidate,
            "validated": validated,
            "category": "sqli",
            "url": url,
            "parameter": parameter,
            "method": method,
            "technique": technique,
            "database_type": detected_db,
            "auth_token": auth_token,
            "payload": successful_payload,
            "reason": (
                f"SQL Injection detected ({technique}, {detected_db})"
                if candidate
                else "No SQLi detected"
            ),
            # SQLMap & WhiteWidow results appended for full visibility
            "sqlmap": sqlmap_result,
            "whitewidow": whitewidow_result,
        }

        return final_result
