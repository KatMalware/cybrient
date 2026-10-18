import os
import sys
import json
import shutil
import asyncio
import tempfile
import subprocess
import re
from urllib.parse import (
    urlparse,
    parse_qsl,
    urlencode,
    urlunparse,
    urljoin,
)

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from payloads import ssrf_payloads


# Signals that the server actually FETCHED and RETURNED internal content.
_INTERNAL_INDICATORS = (
    "ami-id", "instance-id", "ami-launch-index", "root:x:0:0",
    "iam/security-credentials", "internal server error",
    "connection refused", "127.0.0.1", "localhost",
)


def _internal_access_hit(status, body, payload):
    """Return the indicator proving server-side internal access, or None.

    Content-based SSRF proof requires a 200 (the server actually returned the
    internal resource) AND a signal that is NOT merely our reflected payload.
    A 4xx/5xx error echoing the payload URL (even a metadata path containing
    'instance-id') is the server REJECTING the request, not proof of SSRF."""
    if status != 200:
        return None
    low = (body or "").lower()
    pl = (payload or "").lower()
    for ind in _INTERNAL_INDICATORS:
        if ind in low and ind not in pl:
            return ind
    return None


class SSRFTool:
    """Detect Server-Side Request Forgery vulnerabilities.
    Tests for redirect-based SSRF, internal IP access, and
    cloud metadata endpoint exposure.

    Integrates multiple external SSRF scanners for deeper coverage:
    - SSRFmap  : Automatic SSRF fuzzer and exploitation tool
    - Gopherus : Generates gopher links for SSRF exploitation
    - See-SURF : Python scanner to find potential SSRF parameters
    """

    name = "ssrf"

    SSRF_PAYLOADS = ssrf_payloads.INTERNAL_IPS + ssrf_payloads.CLOUD_METADATA

    # Redirect/Open Redirect specific payloads
    REDIRECT_PAYLOADS = ssrf_payloads.REDIRECT_PAYLOADS

    # External tool binary paths — auto-detected at init
    _ssrfmap_bin = None
    _gopherus_bin = None
    _seesurf_bin = None

    def __init__(self, scope):
        self.scope = scope
        # Auto-detect external SSRF tools once
        if SSRFTool._ssrfmap_bin is None:
            SSRFTool._ssrfmap_bin = self._find_tool(
                env_key="SSRFMAP_PATH",
                local_dir="SSRFmap",
                local_script="ssrfmap.py",
                sys_name="ssrfmap"
            )
        if SSRFTool._gopherus_bin is None:
            SSRFTool._gopherus_bin = self._find_tool(
                env_key="GOPHERUS_PATH",
                local_dir="Gopherus",
                local_script="gopherus.py",
                sys_name="gopherus"
            )
        if SSRFTool._seesurf_bin is None:
            SSRFTool._seesurf_bin = self._find_tool(
                env_key="SEESURF_PATH",
                local_dir="See-SURF",
                local_script="see-surf.py",
                sys_name="see-surf"
            )

    # =========================================================
    # EXTERNAL TOOL DISCOVERY
    # =========================================================

    @staticmethod
    def _find_tool(env_key: str, local_dir: str, local_script: str, sys_name: str) -> str:
        """Search for an external tool in multiple locations.

        Lookup order:
        1. Environment variable override (e.g. SSRFMAP_PATH=/path/to/ssrfmap.py)
        2. Project-local folder  (e.g. ./SSRFmap/ssrfmap.py)
        3. System PATH            (e.g. /usr/local/bin/ssrfmap)
        """

        # 1. Environment variable override
        env_path = os.environ.get(env_key, "")
        if env_path and os.path.isfile(env_path):
            return env_path

        # 2. Project-local folder
        project_root = os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))
        )
        local_path = os.path.join(project_root, local_dir, local_script)
        if os.path.isfile(local_path):
            return local_path

        # 3. System PATH
        sys_path = shutil.which(sys_name)
        if sys_path:
            return sys_path

        return ""

    def _build_url(self, url: str, parameter: str, value: str) -> str:
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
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
    # MAIN EXECUTE
    # =========================================================

    # External marker hosts used in the redirect payloads. A real open redirect
    # sends the browser to one of these; echoing it inside a same-origin ?url=
    # query string does not (that was the old false positive).
    _EXTERNAL_MARKERS = ("evil.com", "attacker.example.com")
    _INTERNAL_HOSTS = ("127.0.0.1", "localhost", "[::1]", "::1", "0.0.0.0")

    @staticmethod
    def _effective_target(request_url: str, location: str):
        """Resolve a Location/payload the way a browser would and return its
        (host, port). Handles backslashes, protocol-relative and 'https:host'."""
        if not location:
            return None, None
        loc = location.strip().replace("\\", "/")
        m = re.match(r"^(https?):(?!//)(.+)$", loc, re.IGNORECASE)
        if m:
            loc = f"{m.group(1)}://{m.group(2)}"
        try:
            p = urlparse(urljoin(request_url, loc))
            return (p.hostname or "").lower() or None, p.port
        except Exception:
            return None, None

    def _is_external_redirect(self, request_url: str, location: str) -> bool:
        host, _ = self._effective_target(request_url, location)
        if not host:
            return False
        return any(
            host == m or host.endswith("." + m) for m in self._EXTERNAL_MARKERS
        )

    def _is_internal_ssrf_redirect(
        self, request_url: str, location: str, payload: str
    ) -> bool:
        """True only if the server redirected to the exact internal target we
        injected (host AND port), not merely to its own host — which happens to
        be 127.0.0.1 when scanning a localhost app."""
        loc_host, loc_port = self._effective_target(request_url, location)
        pl_host, pl_port = self._effective_target(request_url, payload)
        if not loc_host or not pl_host:
            return False
        if loc_host not in self._INTERNAL_HOSTS or pl_host not in self._INTERNAL_HOSTS:
            return False
        # Require the injected port so the app's own self-redirect (same host,
        # different/base port, payload only in the query) is not flagged.
        return pl_port is not None and loc_port == pl_port

    async def execute(self, url: str, parameter: str):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        # The parameter need not already be present in the URL — _build_url()
        # adds it, so SSRF (incl. the OAST out-of-band phase) is tested on a GET
        # parameter whether or not a value was supplied. (Bailing here was a
        # false-negative source the accuracy benchmark caught.)

        ssrf_detected = False
        redirect_detected = False
        successful_payload = None
        evidence_details = []

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        # ----- Phase 1: Built-in classic SSRF (internal IP access) -----
        try:
            async with httpx.AsyncClient(
                timeout=8, follow_redirects=True, headers=req_headers
            ) as client:
                for payload in self.SSRF_PAYLOADS:
                    test_url = self._build_url(url, parameter, payload)
                    if not self.scope.is_allowed(test_url):
                        continue
                    try:
                        res = await client.get(test_url)
                        hit = _internal_access_hit(res.status_code, res.text, payload)
                        if hit:
                            ssrf_detected = True
                            successful_payload = payload
                            evidence_details.append({
                                "type": "internal_access",
                                "payload": payload,
                                "indicator": hit,
                                "status": res.status_code,
                                "engine": "builtin",
                            })
                            break
                    except Exception:
                        continue
        except Exception:
            pass

        # ----- Phase 1b: OAST out-of-band confirmation (blind SSRF) -----
        # If a collaborator is configured, inject a unique callback URL. If the
        # target fetches it, the server records the interaction and we have
        # PROOF of blind SSRF — impact with no response-body tell. This is the
        # strongest SSRF signal, so it marks the finding validated/confirmed.
        oast = getattr(self.scope, "oast", None)
        oast_confirmed = False
        if oast is not None and getattr(oast, "available", False):
            try:
                token = oast.new_token()
                callback = oast.payload_url(token)
                test_url = self._build_url(url, parameter, callback)
                if self.scope.is_allowed(test_url):
                    async with httpx.AsyncClient(
                        timeout=8, follow_redirects=True, headers=req_headers
                    ) as client:
                        try:
                            await client.get(test_url)
                        except Exception:
                            pass
                    if await oast.wait_confirmed(token):
                        ssrf_detected = True
                        oast_confirmed = True
                        successful_payload = callback
                        evidence_details.append({
                            "type": "oast_interaction",
                            "payload": callback,
                            "token": token,
                            "indicator": "out-of-band callback received",
                            "engine": "oast",
                        })
            except Exception:
                pass

        # ----- Phase 2: Built-in redirect-based SSRF -----
        if not ssrf_detected:
            try:
                async with httpx.AsyncClient(
                    timeout=8, follow_redirects=False, headers=req_headers
                ) as client:
                    original_value = params.get(parameter, "")
                    try:
                        baseline = await client.get(url)
                        baseline_status = baseline.status_code
                    except Exception:
                        baseline_status = 200

                    for payload in self.REDIRECT_PAYLOADS:
                        test_url = self._build_url(url, parameter, payload)
                        if not self.scope.is_allowed(test_url):
                            continue
                        try:
                            res = await client.get(test_url)
                            if res.status_code in (301, 302, 303, 307, 308):
                                location = res.headers.get("location", "")
                                if self._is_external_redirect(test_url, location):
                                    redirect_detected = True
                                    successful_payload = payload
                                    evidence_details.append({
                                        "type": "open_redirect",
                                        "payload": payload,
                                        "status": res.status_code,
                                        "redirect_to": location,
                                        "engine": "builtin",
                                    })
                                    break
                                if self._is_internal_ssrf_redirect(
                                    test_url, location, payload
                                ):
                                    ssrf_detected = True
                                    successful_payload = payload
                                    evidence_details.append({
                                        "type": "ssrf_redirect",
                                        "payload": payload,
                                        "status": res.status_code,
                                        "redirect_to": location,
                                        "engine": "builtin",
                                    })
                                    break
                            elif res.status_code == 200:
                                body_lower = res.text.lower()
                                if any(ext in body_lower for ext in [
                                    "evil.com", "attacker.example",
                                    "not found", "could not resolve"
                                ]):
                                    ssrf_detected = True
                                    successful_payload = payload
                                    evidence_details.append({
                                        "type": "ssrf_fetch",
                                        "payload": payload,
                                        "status": res.status_code,
                                        "engine": "builtin",
                                    })
                                    break
                        except Exception:
                            continue
            except Exception:
                pass

        # ----- Phase 3: SSRFmap external scanner -----
        ssrfmap_result = await self._run_ssrfmap(url, parameter)
        if ssrfmap_result.get("ssrfmap_vulnerable"):
            ssrf_detected = True
            if not successful_payload:
                successful_payload = ssrfmap_result.get("ssrfmap_payload")
            evidence_details.append({
                "type": "ssrfmap_detection",
                "engine": "ssrfmap",
                "details": ssrfmap_result,
            })

        # ----- Phase 4: See-SURF parameter discovery -----
        seesurf_result = await self._run_seesurf(url)
        if seesurf_result.get("seesurf_params_found"):
            evidence_details.append({
                "type": "seesurf_discovery",
                "engine": "see-surf",
                "ssrf_params": seesurf_result.get("ssrf_parameters", []),
                "details": seesurf_result,
            })

        # ----- Phase 5: Gopherus gopher payload generation -----
        gopherus_result = await self._run_gopherus(url)
        if gopherus_result.get("gopherus_available"):
            evidence_details.append({
                "type": "gopherus_payloads",
                "engine": "gopherus",
                "gopher_links": gopherus_result.get("gopher_payloads", []),
                "details": gopherus_result,
            })

        candidate = ssrf_detected or redirect_detected

        return {
            "success": True,
            "candidate": candidate,
            "validated": candidate,
            "oast_confirmed": oast_confirmed,
            "category": "ssrf",
            "url": url,
            "parameter": parameter,
            "payload": successful_payload,
            "evidence": evidence_details,
            "engines": {
                "builtin": True,
                "ssrfmap": {
                    "available": bool(self._ssrfmap_bin),
                    "ran": ssrfmap_result.get("ssrfmap_ran", False),
                    "vulnerable": ssrfmap_result.get("ssrfmap_vulnerable", False),
                },
                "seesurf": {
                    "available": bool(self._seesurf_bin),
                    "ran": seesurf_result.get("seesurf_ran", False),
                    "params_found": seesurf_result.get("seesurf_params_found", False),
                },
                "gopherus": {
                    "available": bool(self._gopherus_bin),
                    "ran": gopherus_result.get("gopherus_ran", False),
                },
            },
            "reason": (
                "SSRF/redirect vulnerability detected"
                if candidate
                else "No SSRF detected"
            )
        }

    # =========================================================
    # SSRFMAP INTEGRATION
    # =========================================================

    async def _run_ssrfmap(self, url: str, parameter: str) -> dict:
        """Run SSRFmap scanner against the target URL and parameter.

        SSRFmap (github.com/swisskyrepo/SSRFmap) is an automatic SSRF
        fuzzer and exploitation tool that tests various SSRF modules
        including port scanning, file read, and cloud metadata access.
        """

        result = {
            "ssrfmap_available": bool(self._ssrfmap_bin),
            "ssrfmap_ran": False,
            "ssrfmap_vulnerable": False,
            "ssrfmap_payload": None,
            "ssrfmap_output": "",
        }

        if not self._ssrfmap_bin:
            result["install_hint"] = (
                "git clone https://github.com/swisskyrepo/SSRFmap.git && "
                "cd SSRFmap && pip install -r requirements.txt"
            )
            return result

        # External tool bypasses the per-request guard → gate at launch.
        from core.external_tools import ensure_external_allowed
        _ok, _why = ensure_external_allowed(self.scope, url, "ssrfmap")
        if not _ok:
            result["ssrfmap_skipped"] = _why
            return result

        print(f"[*] SSRFmap: Running scan on {url} param={parameter}")

        try:
            # Build SSRFmap command
            # SSRFmap usage: python ssrfmap.py -r request.txt -p <param> -m <module>
            # We create a minimal request file for SSRFmap
            parsed = urlparse(url)
            req_path = parsed.path or "/"
            if parsed.query:
                req_path += f"?{parsed.query}"

            # Create temporary request file for SSRFmap
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".txt", delete=False, prefix="ssrfmap_req_"
            ) as req_file:
                req_content = (
                    f"GET {req_path} HTTP/1.1\r\n"
                    f"Host: {parsed.netloc}\r\n"
                    f"User-Agent: Mozilla/5.0 (Cybrient Security Scanner)\r\n"
                    f"Accept: */*\r\n"
                    f"\r\n"
                )
                req_file.write(req_content)
                req_file_path = req_file.name

            # Determine the python interpreter for SSRFmap
            python_bin = sys.executable or "python3"

            # Run SSRFmap with readfiles module (safe, read-only)
            cmd = [
                python_bin, self._ssrfmap_bin,
                "-r", req_file_path,
                "-p", parameter,
                "-m", "readfiles",
                "--ssl" if parsed.scheme == "https" else "--no-ssl",
            ]

            # Filter out empty/invalid flags
            cmd = [c for c in cmd if c]

            print(f"[*] SSRFmap: Command: {' '.join(cmd[:6])}...")

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=os.path.dirname(self._ssrfmap_bin),
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=90
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                result["ssrfmap_ran"] = True
                result["ssrfmap_timed_out"] = True
                print("[*] SSRFmap: Timed out after 90s")
                return result
            finally:
                # Clean up temp file
                try:
                    os.unlink(req_file_path)
                except OSError:
                    pass

            result["ssrfmap_ran"] = True
            output = stdout.decode("utf-8", errors="replace")
            err_output = stderr.decode("utf-8", errors="replace")
            result["ssrfmap_output"] = output[:2000]

            # Parse SSRFmap output for vulnerability indicators
            output_lower = output.lower()
            if any(indicator in output_lower for indicator in [
                "vulnerable", "ssrf detected", "success",
                "root:x:", "ami-id", "instance-id",
                "meta-data", "computemetadata",
                "/etc/passwd", "file read",
            ]):
                result["ssrfmap_vulnerable"] = True
                result["ssrfmap_payload"] = "SSRFmap detected SSRF"
                print("[*] SSRFmap: SSRF vulnerability detected!")
            else:
                print("[*] SSRFmap: No SSRF detected")

        except FileNotFoundError:
            result["ssrfmap_output"] = "SSRFmap binary not found at expected path"
            print(f"[!] SSRFmap: Binary not found at {self._ssrfmap_bin}")
        except Exception as exc:
            result["ssrfmap_output"] = str(exc)[:500]
            print(f"[!] SSRFmap: Error — {exc}")

        return result

    # =========================================================
    # GOPHERUS INTEGRATION
    # =========================================================

    async def _run_gopherus(self, url: str) -> dict:
        """Run Gopherus to generate gopher protocol payloads.

        Gopherus (github.com/tarunkant/Gopherus) generates gopher
        links for exploiting SSRF and gaining RCE in various servers
        like MySQL, FastCGI, Memcached, Redis, SMTP, Zabbix, etc.

        Since Gopherus is interactive, we run it in non-interactive
        batch mode to generate payloads for common server types.
        """

        result = {
            "gopherus_available": bool(self._gopherus_bin),
            "gopherus_ran": False,
            "gopher_payloads": [],
        }

        if not self._gopherus_bin:
            result["install_hint"] = (
                "git clone https://github.com/tarunkant/Gopherus.git && "
                "cd Gopherus && chmod +x install.sh && sudo ./install.sh"
            )
            return result

        print(f"[*] Gopherus: Generating gopher payloads for SSRF exploitation")

        python_bin = sys.executable or "python3"

        # Generate payloads for common backend services
        # Each server type gets a gopher payload
        server_types = ["mysql", "redis", "fastcgi", "memcached", "smtp"]

        for server_type in server_types:
            try:
                # Gopherus is interactive — feed it input via stdin
                # Input format depends on server type
                stdin_input = self._get_gopherus_input(server_type)

                cmd = [python_bin, self._gopherus_bin, "--exploit", server_type]

                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=os.path.dirname(self._gopherus_bin),
                )

                try:
                    stdout, stderr = await asyncio.wait_for(
                        proc.communicate(input=stdin_input.encode()),
                        timeout=15
                    )
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.communicate()
                    continue

                result["gopherus_ran"] = True
                output = stdout.decode("utf-8", errors="replace")

                # Extract gopher:// URLs from output
                for line in output.splitlines():
                    line = line.strip()
                    if line.startswith("gopher://"):
                        result["gopher_payloads"].append({
                            "server_type": server_type,
                            "payload": line[:500],
                        })
                        break

            except Exception as exc:
                print(f"[!] Gopherus ({server_type}): Error — {exc}")
                continue

        payload_count = len(result["gopher_payloads"])
        if payload_count > 0:
            print(f"[*] Gopherus: Generated {payload_count} gopher payloads")
        else:
            print("[*] Gopherus: No gopher payloads generated")

        return result

    @staticmethod
    def _get_gopherus_input(server_type: str) -> str:
        """Generate non-interactive stdin input for Gopherus
        based on the target server type."""

        if server_type == "mysql":
            # MySQL: needs username, then query
            return "root\nSELECT version();\n"
        elif server_type == "redis":
            # Redis: needs a reverse shell command or phpshell path
            return "/var/www/html/shell.php\n<?php echo 'cybrient_ssrf_test'; ?>\n"
        elif server_type == "fastcgi":
            # FastCGI: needs filepath
            return "/var/www/html/index.php\nid\n"
        elif server_type == "memcached":
            # Memcached: needs payload type
            return "stats\n"
        elif server_type == "smtp":
            # SMTP: needs email addresses
            return "test@target.com\nattacker@test.com\nSSRF Test\n"
        else:
            return "\n"

    # =========================================================
    # SEE-SURF INTEGRATION
    # =========================================================

    async def _run_seesurf(self, url: str) -> dict:
        """Run See-SURF to discover potential SSRF parameters.

        See-SURF (github.com/In3tinct/See-SURF) is a Python-based
        scanner that crawls a target and identifies parameters that
        are potentially vulnerable to SSRF by analyzing parameter
        names, values, and request patterns.
        """

        result = {
            "seesurf_available": bool(self._seesurf_bin),
            "seesurf_ran": False,
            "seesurf_params_found": False,
            "ssrf_parameters": [],
            "seesurf_output": "",
        }

        if not self._seesurf_bin:
            result["install_hint"] = (
                "git clone https://github.com/In3tinct/See-SURF.git && "
                "cd See-SURF && pip install -r requirements.txt"
            )
            return result

        # External tool bypasses the per-request guard → gate at launch.
        from core.external_tools import ensure_external_allowed
        _ok, _why = ensure_external_allowed(self.scope, url, "seesurf")
        if not _ok:
            result["seesurf_skipped"] = _why
            return result

        print(f"[*] See-SURF: Scanning {url} for potential SSRF parameters")

        try:
            python_bin = sys.executable or "python3"

            # See-SURF usage: python3 see-surf.py -H <url>
            cmd = [
                python_bin, self._seesurf_bin,
                "-H", url,
            ]

            # Add cookie header if available
            if getattr(self.scope, "cookie", None):
                cmd.extend(["-c", self.scope.cookie])

            print(f"[*] See-SURF: Command: {' '.join(cmd[:5])}...")

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=os.path.dirname(self._seesurf_bin),
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=120
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                result["seesurf_ran"] = True
                result["seesurf_timed_out"] = True
                print("[*] See-SURF: Timed out after 120s")
                return result

            result["seesurf_ran"] = True
            output = stdout.decode("utf-8", errors="replace")
            result["seesurf_output"] = output[:2000]

            # Parse See-SURF output for discovered SSRF parameters
            # See-SURF typically outputs lines like:
            # "POSSIBLE SSRF PARAMETER: url" or "Found: param_name"
            output_lower = output.lower()
            for line in output.splitlines():
                line_lower = line.strip().lower()
                if any(keyword in line_lower for keyword in [
                    "ssrf", "possible", "found", "parameter",
                    "vulnerable", "url_param", "redirect"
                ]):
                    # Extract parameter name if present
                    parts = line.strip().split(":")
                    if len(parts) >= 2:
                        param_name = parts[-1].strip()
                        if param_name and len(param_name) < 100:
                            result["ssrf_parameters"].append(param_name)

            if result["ssrf_parameters"]:
                result["seesurf_params_found"] = True
                print(
                    f"[*] See-SURF: Found {len(result['ssrf_parameters'])} "
                    f"potential SSRF parameters: {result['ssrf_parameters'][:5]}"
                )
            else:
                print("[*] See-SURF: No SSRF parameters discovered")

        except FileNotFoundError:
            result["seesurf_output"] = "See-SURF binary not found"
            print(f"[!] See-SURF: Binary not found at {self._seesurf_bin}")
        except Exception as exc:
            result["seesurf_output"] = str(exc)[:500]
            print(f"[!] See-SURF: Error — {exc}")

        return result
