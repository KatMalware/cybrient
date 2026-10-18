"""Scan checkpointing for resumable named workspaces.

A long autonomous scan can die (crash, Ctrl-C, deadline, provider outage). This
persists the *resumable* parts of the agent state to ``<run_dir>/checkpoint.json``
periodically, so re-running with the same ``--run-name --resume`` picks up where
it left off instead of restarting: already-attempted tasks are restored (the
planner then skips them via ``state.is_attempted``), and prior findings +
attack surface are carried forward.

Deterministic, offline, JSON. Separate from ``state.json`` (which is the
reporting/dashboard view with a finding subset); the checkpoint stores full
finding fields so findings reconstruct exactly.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

CHECKPOINT_FILE = "checkpoint.json"
VERSION = 1


def checkpoint_path(run_dir: str) -> str:
    return os.path.join(run_dir, CHECKPOINT_FILE)


def save_checkpoint(state, run_dir: str, scope=None,
                    status: str = "running", step: int = 0) -> bool:
    """Persist resumable state. Never raises (returns False on failure)."""
    try:
        data = {
            "version": VERSION,
            "target": getattr(state, "target", ""),
            "status": status,                 # running | complete | interrupted
            "step": int(step),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "attempted_tasks": [list(t) for t in (getattr(state, "attempted_tasks", None) or [])],
            "findings": [f.to_dict() for f in (getattr(state, "findings", None) or [])
                         if hasattr(f, "to_dict")],
            "attack_surface": {
                "endpoints": sorted(getattr(state.attack_surface, "endpoints", set()) or []),
                "parameters": sorted(getattr(state.attack_surface, "parameters", set()) or []),
                "pages": list(getattr(state.attack_surface, "pages", []) or []),
            },
            "discovered_api_urls": list(getattr(scope, "discovered_api_urls", []) or []),
        }
        os.makedirs(run_dir, exist_ok=True)
        tmp = checkpoint_path(run_dir) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2, default=str)
        os.replace(tmp, checkpoint_path(run_dir))   # atomic — never a half-written file
        return True
    except Exception as exc:
        print(f"[!] Checkpoint save error: {exc}")
        return False


def load_checkpoint(run_dir: str):
    """Return the checkpoint dict, or None if there is none / it is unreadable."""
    path = checkpoint_path(run_dir)
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("version") == VERSION:
            return data
    except Exception as exc:
        print(f"[!] Checkpoint load error: {exc}")
    return None


def restore_into(state, data: dict, scope=None) -> dict:
    """Repopulate agent state from a checkpoint. Returns a short summary of what
    was restored (counts) for logging."""
    restored = {"attempted": 0, "findings": 0, "endpoints": 0}
    for t in (data.get("attempted_tasks") or []):
        try:
            state.attempted_tasks.add(tuple(t))
            restored["attempted"] += 1
        except Exception:
            pass

    from agent.findings import Finding
    valid = set(getattr(Finding, "__dataclass_fields__", {}).keys())
    for fd in (data.get("findings") or []):
        if not isinstance(fd, dict):
            continue
        try:
            f = Finding(**{k: v for k, v in fd.items() if k in valid})
            # status isn't a constructor-critical field but carries the tier
            if "status" in fd:
                f.status = fd["status"]
            state.findings.append(f)
            restored["findings"] += 1
        except Exception:
            pass

    asf = data.get("attack_surface") or {}
    try:
        state.attack_surface.endpoints.update(asf.get("endpoints", []) or [])
        state.attack_surface.parameters.update(asf.get("parameters", []) or [])
        for pg in (asf.get("pages") or []):
            if pg not in state.attack_surface.pages:
                state.attack_surface.pages.append(pg)
        restored["endpoints"] = len(asf.get("endpoints", []) or [])
    except Exception:
        pass

    if scope is not None and data.get("discovered_api_urls"):
        try:
            cur = list(getattr(scope, "discovered_api_urls", []) or [])
            scope.discovered_api_urls = list(dict.fromkeys(cur + list(data["discovered_api_urls"])))
        except Exception:
            pass
    return restored
