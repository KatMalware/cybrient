import os
import sys
import json
import shutil
import asyncio
import tempfile


class NiktoTool:
    """Run Nikto web server vulnerability scanner as the final scan step.

    Nikto is a comprehensive web server scanner that tests for:
    - Dangerous HTTP methods (PUT, DELETE, TRACE, etc.)
    - Outdated server software and known vulnerabilities
    - Default files, directories, and CGI scripts
    - Server misconfigurations and information disclosure
    - SSL/TLS certificate issues
    - Common web server security problems

    Auto-detects Nikto from:
    1. Project nikto/ folder (nikto/program/nikto.pl)
    2. System PATH (nikto command)
    3. NIKTO_PATH environment variable
    """

    name = "nikto"

    # Nikto binary path — auto-detected at init
    _nikto_bin = None

    def __init__(self, scope):
        self.scope = scope
        # Auto-detect nikto binary once
        if NiktoTool._nikto_bin is None:
            NiktoTool._nikto_bin = self._find_nikto()

    @staticmethod
    def _find_nikto() -> str:
        """Search for Nikto in multiple locations."""

        # 1. Environment variable override
        env_path = os.environ.get("NIKTO_PATH", "")
        if env_path and os.path.isfile(env_path):
            return env_path

        # 2. Project nikto/ folder
        project_root = os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))
        )
        local_nikto = os.path.join(
            project_root, "nikto", "program", "nikto.pl"
        )
        if os.path.isfile(local_nikto):
            return local_nikto

        # 3. System PATH
        sys_nikto = shutil.which("nikto")
        if sys_nikto:
            return sys_nikto

        # 4. Common install locations
        common_paths = [
            "/usr/bin/nikto",
            "/usr/local/bin/nikto",
            "/opt/nikto/program/nikto.pl",
            os.path.expanduser("~/nikto/program/nikto.pl"),
        ]
        for p in common_paths:
            if os.path.isfile(p):
                return p

        return ""

    async def execute(
        self,
        url: str,
        tuning: str = "",
        timeout: int = 180,
        max_time: int = 120,
    ) -> dict:
        """Run Nikto against a target URL.

        Args:
            url: Target URL to scan.
            tuning: Nikto tuning string to control scan types.
                    1 = Interesting File / Seen in logs
                    2 = Misconfiguration / Default File
                    3 = Information Disclosure
                    4 = Injection (XSS/Script/HTML)
                    5 = Remote File Retrieval - Inside Web Root
                    6 = Denial of Service (skipped by default)
                    7 = Remote File Retrieval - Server Wide
                    8 = Command Execution / Remote Shell
                    9 = SQL Injection
                    0 = File Upload
                    a = Authentication Bypass
                    b = Software Identification
                    c = Remote Source Inclusion
                    x = Reverse Tuning (exclude these tests)
                    Example: "123489ab" for comprehensive without DoS.
            timeout: Maximum seconds to wait for Nikto subprocess.
            max_time: Nikto's own -maxtime in seconds.

        Returns:
            dict with scan results, findings, and server info.
        """

        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        if not NiktoTool._nikto_bin:
            return {
                "success": False,
                "error": "Nikto not installed",
                "install_hint": (
                    "Install Nikto into the nikto/ folder:\n"
                    "  cd nikto/ && git clone https://github.com/sullo/nikto.git .\n"
                    "Or: sudo apt install nikto\n"
                    "Or: set NIKTO_PATH=/path/to/nikto.pl in .env"
                ),
            }

        # Governor/metadata enforcement at the external-tool launch boundary
        # (scope allowlist already checked above).
        from core.external_tools import ensure_external_allowed
        _ok, _why = ensure_external_allowed(self.scope, url, "nikto")
        if not _ok:
            return {"success": True, "candidate": False, "skipped": _why,
                    "category": "nikto", "url": url}

        # Determine if nikto.pl needs perl
        nikto_cmd = NiktoTool._nikto_bin
        is_perl_script = nikto_cmd.endswith(".pl")

        # Build output temp file for JSON parsing
        tmp_file = None
        try:
            tmp_fd, tmp_file = tempfile.mkstemp(
                prefix="cybrient_nikto_", suffix=".json"
            )
            os.close(tmp_fd)

            # Build command
            cmd = []
            if is_perl_script:
                perl_bin = shutil.which("perl")
                if not perl_bin:
                    return {
                        "success": False,
                        "error": "Perl not found — required to run nikto.pl",
                    }
                cmd.append(perl_bin)

            cmd.extend([
                nikto_cmd,
                "-h", url,
                "-Format", "json",
                "-output", tmp_file,
                "-maxtime", str(max_time),
                "-nointeractive",
                "-C", "all",        # Check all CGI dirs
            ])

            # Add tuning if specified
            if tuning:
                cmd.extend(["-Tuning", tuning])

            # Forward cookies/auth from scope
            if getattr(self.scope, "cookie", None):
                header_name = getattr(
                    self.scope, "auth_header_name", "Cookie"
                )
                if header_name.lower() == "cookie":
                    cmd.extend([
                        "-id", self.scope.cookie,
                    ])

            print(f"[*] Nikto: Running scan on {url}")
            print(f"[*] Nikto: Command: {' '.join(cmd[:6])}...")

            # Build env so Nikto's Perl deps (e.g. XML::Writer) resolve even
            # when installed in a user-level lib (no root). Harmless if absent.
            nikto_env = os.environ.copy()
            _perl_libs = [
                os.path.expanduser("~/perl5/lib/perl5"),
            ]
            _existing = nikto_env.get("PERL5LIB", "")
            _parts = [p for p in _perl_libs if os.path.isdir(p)]
            if _existing:
                _parts.append(_existing)
            if _parts:
                nikto_env["PERL5LIB"] = os.pathsep.join(_parts)

            # Run Nikto as async subprocess
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=nikto_env,
            )

            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    proc.communicate(), timeout=timeout
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                print(f"[!] Nikto: Timed out after {timeout}s")
                return {
                    "success": True,
                    "candidate": False,
                    "nikto_available": True,
                    "nikto_timed_out": True,
                    "findings": [],
                    "summary": f"Nikto scan timed out after {timeout}s",
                }

            stdout_text = stdout_bytes.decode("utf-8", errors="replace")
            stderr_text = stderr_bytes.decode("utf-8", errors="replace")

            # Parse JSON output file
            findings = []
            server_info = {}
            try:
                if os.path.isfile(tmp_file) and os.path.getsize(tmp_file) > 0:
                    with open(tmp_file, "r") as f:
                        nikto_data = json.load(f)

                    # Nikto JSON format varies; handle both array and object
                    if isinstance(nikto_data, dict):
                        hosts = nikto_data.get("host", [])
                        if isinstance(hosts, dict):
                            hosts = [hosts]
                        for host in hosts:
                            # Server info
                            if isinstance(host, dict):
                                server_info = {
                                    "ip": host.get("ip", ""),
                                    "hostname": host.get("hostname", ""),
                                    "port": host.get("port", ""),
                                    "banner": host.get("banner", ""),
                                }
                                items = host.get("items", [])
                                if isinstance(items, list):
                                    for item in items:
                                        findings.append({
                                            "id": item.get("id", ""),
                                            "osvdb": item.get("osvdbid", item.get("OSVDB", "")),
                                            "method": item.get("method", "GET"),
                                            "uri": item.get("uri", item.get("url", "")),
                                            "description": item.get(
                                                "msg",
                                                item.get("description", "")
                                            ),
                                            "references": item.get("references", ""),
                                        })
                    elif isinstance(nikto_data, list):
                        for entry in nikto_data:
                            if isinstance(entry, dict):
                                findings.append({
                                    "id": entry.get("id", ""),
                                    "description": entry.get(
                                        "msg",
                                        entry.get("description", "")
                                    ),
                                    "uri": entry.get("uri", entry.get("url", "")),
                                })
            except (json.JSONDecodeError, Exception) as parse_err:
                print(f"[!] Nikto: JSON parse error: {parse_err}")
                # Fallback: parse stdout for findings
                findings = self._parse_stdout_findings(stdout_text)

            # If JSON parsing yielded nothing, parse stdout
            if not findings:
                findings = self._parse_stdout_findings(stdout_text)

            # Categorize findings by severity
            critical_keywords = [
                "remote shell", "command execution", "remote code",
                "backdoor", "rootkit",
            ]
            high_keywords = [
                "sql injection", "xss", "file inclusion",
                "directory traversal", "upload", "authentication bypass",
                "default password", "admin", "phpinfo",
            ]
            medium_keywords = [
                "directory listing", "trace", "options",
                "server version", "outdated", "x-powered-by",
                "x-frame-options", "content-type-options",
                "cors", "strict-transport",
            ]

            for f in findings:
                desc_lower = f.get("description", "").lower()
                if any(k in desc_lower for k in critical_keywords):
                    f["severity"] = "critical"
                elif any(k in desc_lower for k in high_keywords):
                    f["severity"] = "high"
                elif any(k in desc_lower for k in medium_keywords):
                    f["severity"] = "medium"
                else:
                    f["severity"] = "info"

            # Build summary
            crit_count = sum(1 for f in findings if f.get("severity") == "critical")
            high_count = sum(1 for f in findings if f.get("severity") == "high")
            med_count = sum(1 for f in findings if f.get("severity") == "medium")
            info_count = sum(1 for f in findings if f.get("severity") == "info")

            summary = (
                f"Nikto found {len(findings)} items: "
                f"{crit_count} critical, {high_count} high, "
                f"{med_count} medium, {info_count} info"
            )

            if findings:
                print(f"[!] Nikto: {summary}")
            else:
                print("[*] Nikto: No findings detected")
                summary = "Nikto scan completed — no issues found"

            result = {
                "success": True,
                "candidate": len(findings) > 0,
                "validated": crit_count > 0 or high_count > 0,
                "category": "nikto",
                "url": url,
                "nikto_available": True,
                "server_info": server_info,
                "findings": findings[:50],  # Cap at 50 to avoid bloat
                "finding_count": len(findings),
                "critical_count": crit_count,
                "high_count": high_count,
                "medium_count": med_count,
                "info_count": info_count,
                "summary": summary,
            }

            return result

        except Exception as exc:
            print(f"[!] Nikto: Error running scan: {exc}")
            return {
                "success": False,
                "nikto_available": True,
                "error": str(exc),
            }
        finally:
            # Cleanup temp file
            if tmp_file and os.path.exists(tmp_file):
                try:
                    os.unlink(tmp_file)
                except Exception:
                    pass

    @staticmethod
    def _parse_stdout_findings(stdout_text: str) -> list:
        """Parse Nikto stdout for findings when JSON output is unavailable."""
        findings = []
        for line in stdout_text.splitlines():
            line = line.strip()
            # Nikto prefixes findings with "+ " in stdout
            if line.startswith("+ ") and ":" in line:
                # Skip status/info lines
                skip_prefixes = [
                    "+ Target IP:",
                    "+ Target Hostname:",
                    "+ Target Port:",
                    "+ Start Time:",
                    "+ End Time:",
                    "+ Server:",
                    "+ No web server",
                    "+ ERROR:",
                    "+ 0 host(s)",
                    "+ 1 host(s)",
                ]
                if any(line.startswith(sp) for sp in skip_prefixes):
                    continue

                desc = line[2:].strip()  # Remove "+ " prefix
                # Extract OSVDB ID if present
                osvdb = ""
                if "OSVDB-" in desc:
                    parts = desc.split(":", 1)
                    if len(parts) == 2:
                        osvdb = parts[0].strip()
                        desc = parts[1].strip()

                findings.append({
                    "id": osvdb or f"NIKTO-{len(findings)+1}",
                    "osvdb": osvdb,
                    "description": desc,
                    "uri": "",
                    "severity": "info",
                })

        return findings
