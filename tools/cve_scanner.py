"""CVE Scanner — active detection of ~200 current CVEs via nuclei templates.

Reads a curated CVE feed (datasets/cve_feed.json, generated from the installed
nuclei-templates set) and runs nuclei restricted to exactly those templates, so
the scan is fast and focused instead of loading the full template library.

Each matched CVE becomes a separate structured finding, so the exploit agent can
expand them into individual Finding objects.
"""
import os
import json
import shutil
import asyncio


class CVEScannerTool:
    """Run a focused nuclei scan for a curated set of current CVEs."""

    name = "cve_scan"

    # Resolve project root (…/cybrient-pentesting-agent) from this file.
    _ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    _FEED = os.path.join(_ROOT, "datasets", "cve_feed.json")
    _TEMPLATE_ROOT = os.path.expanduser("~/nuclei-templates")

    def __init__(self, scope):
        self.scope = scope
        self._templates, self._meta = self._load_feed()

    # ------------------------------------------------------------------
    # Feed loading
    # ------------------------------------------------------------------

    def _load_feed(self):
        """Return (list_of_abs_template_paths, {cve_id: meta})."""
        templates, meta = [], {}
        try:
            with open(self._FEED) as f:
                feed = json.load(f)
        except Exception:
            return templates, meta

        for entry in feed.get("cves", []):
            rel = entry.get("template", "")
            if not rel:
                continue
            abspath = os.path.join(self._TEMPLATE_ROOT, rel)
            if os.path.isfile(abspath):
                templates.append(abspath)
            meta[entry["id"].upper()] = {
                "name": entry.get("name", entry["id"]),
                "severity": (entry.get("severity") or "high").lower(),
                "year": entry.get("year"),
            }
        return templates, meta

    # ------------------------------------------------------------------
    # Binary resolution (mirrors nuclei_runner)
    # ------------------------------------------------------------------

    def _nuclei_bin(self):
        path = shutil.which("nuclei")
        if path:
            return path
        for cand in (
            os.path.expanduser("~/go/bin/nuclei"),
            "/usr/local/bin/nuclei",
            "/usr/bin/nuclei",
        ):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        return None

    # ------------------------------------------------------------------
    # Main entry
    # ------------------------------------------------------------------

    async def execute(self, url: str, timeout: int = 240):
        if self.scope is not None and not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        nuclei_path = self._nuclei_bin()
        if not nuclei_path:
            return {
                "success": False,
                "candidate": False,
                "error": "Nuclei binary not installed",
                "install_hint": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
            }

        if not self._templates:
            return {
                "success": False,
                "candidate": False,
                "error": "CVE feed empty or missing (datasets/cve_feed.json)",
                "hint": "Regenerate the feed from nuclei-templates.",
            }

        cmd = [
            nuclei_path,
            "-u", url,
            "-t", ",".join(self._templates),
            "-jsonl",
            "-silent",
            "-no-interactsh",   # avoid external OOB dependency in CI/offline
        ]

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.communicate()
            except Exception:
                pass
            return {
                "success": True,
                "candidate": False,
                "timed_out": True,
                "cve_findings": [],
                "count": 0,
                "templates_tested": len(self._templates),
                "reason": f"CVE scan timed out after {timeout}s",
            }
        except Exception as exc:
            return {"success": False, "candidate": False, "error": str(exc)}

        cve_findings = []
        for line in stdout.decode(errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                hit = json.loads(line)
            except Exception:
                continue
            tid = str(hit.get("template-id", "")).upper()
            info = hit.get("info", {}) or {}
            meta = self._meta.get(tid, {})
            cve_findings.append({
                "cve_id": tid or hit.get("template-id", "unknown"),
                "name": info.get("name") or meta.get("name") or tid,
                "severity": (info.get("severity")
                             or meta.get("severity") or "high").lower(),
                "matched_at": hit.get("matched-at") or hit.get("host") or url,
                "type": hit.get("type", "http"),
                "description": (info.get("description") or "")[:500],
                "reference": info.get("reference", []),
            })

        count = len(cve_findings)
        return {
            "success": True,
            "candidate": count > 0,
            "cve_findings": cve_findings,
            "count": count,
            "templates_tested": len(self._templates),
            "reason": (
                f"{count} CVE(s) matched out of {len(self._templates)} tested"
                if count else
                f"No CVEs matched ({len(self._templates)} templates tested)"
            ),
        }
