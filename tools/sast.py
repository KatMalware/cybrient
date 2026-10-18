"""SAST tool — static analysis of a local codebase or single file.

Walks a directory (skipping vendor/build dirs), applies language-aware regex
rules + hardcoded-secret rules line by line, and returns matches as finding
dicts. Pairs with the DAST pipeline to give Strix-style grey-box coverage:
scan the running app AND its source.

`scan_path()` is a pure function (easy to test); `SASTTool` wraps it in the
tool interface; `to_findings()` converts results into Finding objects for the
normal report pipeline.
"""
import asyncio
import os
from typing import Optional

from agent.findings import Finding
from payloads.sast_rules import (
    compile_rules, SKIP_DIRS, SOURCE_EXTS, MAX_FILE_BYTES,
)

_RULES, _SECRET_RULES = compile_rules()


def _looks_binary(sample: bytes) -> bool:
    return b"\x00" in sample


def _iter_source_files(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        # Prune skip dirs in place so os.walk doesn't descend into them.
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext in SOURCE_EXTS:
                yield os.path.join(dirpath, fn)


def scan_path(root: str) -> dict:
    """Scan a directory or single file. Returns findings + scan stats."""
    if not os.path.exists(root):
        return {"success": False, "error": f"Path not found: {root}"}

    files = [root] if os.path.isfile(root) else list(_iter_source_files(root))
    findings = []
    scanned = 0
    seen = set()

    for path in files:
        ext = os.path.splitext(path)[1].lower()
        if ext not in SOURCE_EXTS:
            continue
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, "rb") as fh:
                raw = fh.read()
            if _looks_binary(raw[:1024]):
                continue
            text = raw.decode("utf-8", errors="replace")
        except Exception:
            continue

        scanned += 1
        applicable = [r for r in _RULES if ext in r["exts"]]
        rel = os.path.relpath(path, root) if os.path.isdir(root) else os.path.basename(path)

        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(line) > 1000:
                line = line[:1000]
            for r in applicable + _SECRET_RULES:
                if r["_rx"].search(line):
                    key = (rel, lineno, r["id"])
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append({
                        "file": rel,
                        "line": lineno,
                        "rule": r["id"],
                        "category": r["category"],
                        "severity": r["severity"],
                        "cwe": r.get("cwe", ""),
                        "message": r["message"],
                        "remediation": r["remediation"],
                        "snippet": line.strip()[:200],
                    })

    return {
        "success": True,
        "findings": findings,
        "scanned_files": scanned,
        "match_count": len(findings),
    }


def to_findings(result: dict) -> list:
    """Convert scan_path() matches into Finding objects for reporting."""
    out = []
    for m in result.get("findings", []):
        out.append(Finding(
            title=f"{m['message']}",
            category=m["category"],
            severity=m["severity"],
            confidence="medium",
            url=f"{m['file']}:{m['line']}",   # file:line as the locator
            parameter=m["rule"],
            description=f"{m['message']} (rule {m['rule']})\n    {m['snippet']}",
            evidence=[{"file": m["file"], "line": m["line"], "snippet": m["snippet"]}],
            remediation=m["remediation"],
            cwe_id=m.get("cwe", ""),
            verification="static",
        ))
    return out


class SASTTool:
    name = "sast"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, path=None, url=None, **kwargs):
        target = path or url
        if not target:
            return {"success": False, "category": "sast",
                    "reason": "No code path provided (pass a local directory or file)."}
        if isinstance(target, str) and target.startswith(("http://", "https://")):
            return {"success": False, "category": "sast",
                    "reason": "SAST scans local source, not URLs — pass a directory/file path."}

        result = await asyncio.to_thread(scan_path, target)
        result.setdefault("category", "sast")
        result["candidate"] = bool(result.get("findings"))
        result["validated"] = False
        if result.get("success"):
            result["reason"] = (
                f"Scanned {result.get('scanned_files', 0)} source files — "
                f"{result.get('match_count', 0)} static findings"
            )
        else:
            result["reason"] = result.get("error", "SAST scan failed")
        return result
