"""Per-endpoint coverage ledger — honest accountability for what was tested.

The scan already tracks *tool-level* coverage ("41/49 tools ran") and typed
hypotheses, but nothing consolidates, per discovered endpoint: was it tested,
what was the outcome, and — if untested — why. This pass builds that ledger
deterministically from state the scan already holds (attack surface, attempted
tasks, findings), so the operator can see coverage gaps instead of assuming the
scan was exhaustive.

Per-endpoint status:
    confirmed     a finding with a demonstrated/validated outcome landed here
    inconclusive  only a suspected-tier finding here (needs manual confirmation)
    tested        at least one tool ran here and found nothing (clean)
    untested      discovered but never attempted (reason recorded)

Deterministic, offline. Run after reconciliation + PoC validation so finding
statuses are final.
"""
from __future__ import annotations

from urllib.parse import urlparse


def _norm(url: str) -> str:
    """Path-level key: drop query, trailing slash, lowercase (mirrors
    AgentState._normalize_url_path so it joins with attempted_tasks)."""
    if not url:
        return ""
    try:
        return (urlparse(url).path or "").rstrip("/").lower() or "/"
    except Exception:
        return str(url).lower()


_CONFIRMED_TIERS = {"exploited", "validated"}


def build_ledger(state, scope=None) -> dict:
    # 1. discovered endpoints (crawler attack surface + SPA-discovered API URLs)
    discovered = set()
    try:
        for e in getattr(state.attack_surface, "endpoints", None) or []:
            discovered.add(_norm(e))
    except Exception:
        pass
    for u in (getattr(scope, "discovered_api_urls", None) or []):
        discovered.add(_norm(u))

    # 2. which tools were attempted per path (monotonic progress tracking)
    attempted: dict = {}
    for key in (getattr(state, "attempted_tasks", None) or []):
        # key = (tool, norm_path, parameter, method)
        try:
            tool, path = key[0], key[1]
        except Exception:
            continue
        attempted.setdefault(path or "/", set()).add(tool)

    # 3. findings per path, with their final status tier
    findings_by_path: dict = {}
    for f in (getattr(state, "findings", None) or []):
        findings_by_path.setdefault(_norm(getattr(f, "url", "")), []).append(f)

    all_paths = discovered | set(attempted) | set(findings_by_path)
    all_paths.discard("")

    rows = []
    for path in sorted(all_paths):
        tools = sorted(attempted.get(path, set()))
        fs = findings_by_path.get(path, [])
        tiers = {(getattr(f, "status", "") or "").lower() for f in fs}
        if tiers & _CONFIRMED_TIERS:
            status, reason = "confirmed", ""
        elif fs:
            status, reason = "inconclusive", "only suspected-tier signal — manual confirmation needed"
        elif tools:
            status, reason = "tested", ""
        else:
            status, reason = "untested", "discovered but not attempted (planner budget/steps or off-scope)"
        rows.append({
            "endpoint": path,
            "status": status,
            "reason": reason,
            "tools_run": tools,
            "finding_count": len(fs),
            "discovered": path in discovered,
        })

    counts = {"confirmed": 0, "inconclusive": 0, "tested": 0, "untested": 0}
    for r in rows:
        counts[r["status"]] += 1
    total = len(rows)
    exercised = counts["confirmed"] + counts["inconclusive"] + counts["tested"]
    summary = {
        "endpoints_total": total,
        **counts,
        "coverage_pct": round(100.0 * exercised / total, 1) if total else 0.0,
    }
    return {"endpoints": rows, "summary": summary}


def render_ledger(ledger: dict, limit_untested: int = 10) -> str:
    s = ledger["summary"]
    out = ["Coverage ledger (per endpoint)", "=" * 64,
           f"discovered={s['endpoints_total']}  confirmed={s['confirmed']}  "
           f"inconclusive={s['inconclusive']}  tested={s['tested']}  "
           f"untested={s['untested']}  → coverage {s['coverage_pct']}%"]
    untested = [r for r in ledger["endpoints"] if r["status"] == "untested"]
    if untested:
        out.append("-" * 64)
        out.append(f"untested endpoints ({len(untested)}; showing up to {limit_untested}):")
        for r in untested[:limit_untested]:
            out.append(f"  {r['endpoint']}  — {r['reason']}")
    return "\n".join(out)
