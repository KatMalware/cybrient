import asyncio
import json
import os
import shutil


class NucleiTool:
    """Run Nuclei vulnerability scanner if installed."""

    name = "nuclei"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url: str, severity: str = "medium,high,critical"):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        nuclei_path = shutil.which("nuclei")
        if not nuclei_path:
            for _cand in (
                os.path.expanduser("~/go/bin/nuclei"),
                "/usr/local/bin/nuclei",
                "/usr/bin/nuclei",
            ):
                if os.path.isfile(_cand) and os.access(_cand, os.X_OK):
                    nuclei_path = _cand
                    break
        if not nuclei_path:
            return {
                "success": False,
                "error": "Nuclei binary not installed on system",
                "install_hint": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
            }

        # Governor/metadata enforcement at the external-tool launch boundary
        # (scope allowlist already checked above).
        from core.external_tools import ensure_external_allowed, rate_args
        _ok, _why = ensure_external_allowed(self.scope, url, "nuclei")
        if not _ok:
            return {"success": True, "candidate": False, "skipped": _why,
                    "category": "nuclei", "url": url}

        try:
            proc = await asyncio.create_subprocess_exec(
                nuclei_path,
                "-u", url,
                "-severity", severity,
                "-jsonl",
                "-silent",
                *rate_args(self.scope, "nuclei"),   # honour the global rate limit
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=120)

            findings = []
            for line in stdout.decode().splitlines():
                if line.strip():
                    try:
                        findings.append(json.loads(line))
                    except Exception:
                        pass

            return {
                "success": True,
                "candidate": len(findings) > 0,
                "findings": findings,
                "count": len(findings)
            }

        except FileNotFoundError:
            return {
                "success": False,
                "error": "Nuclei binary not found / not executable",
                "install_hint": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
            }
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.communicate()
            except Exception:
                pass
            return {"success": False, "error": "Nuclei scan timed out after 120s"}
        except Exception as exc:
            # Never return an empty error string (TimeoutError etc. stringify to "").
            msg = str(exc).strip() or f"{type(exc).__name__}"
            return {"success": False, "error": msg}
