"""Benchmark runner + scorer.

Runs each labelled case's real detection tool against the matching in-process
app and scores TP / FP / FN / TN → precision, recall, F1, false-positive rate.
Offline and deterministic. Also usable as a regression gate (assert on the
metrics) and from the CLI (`cybrient benchmark`).
"""
from __future__ import annotations

import inspect

from benchmark.app import benchmark_apps
from benchmark.corpus import CASES


async def _call_tool(tool, url, param):
    """Invoke a tool's execute(), passing `parameter` only if its signature
    accepts it (signatures differ across tools)."""
    params = inspect.signature(tool.execute).parameters
    kwargs = {}
    if "parameter" in params:
        kwargs["parameter"] = param
    return await tool.execute(url, **kwargs)


def _reported(tool: str, res: dict) -> bool:
    """Would the AGENT actually raise a finding from this tool result? Mirrors
    the agent's gates so the benchmark measures REPORTED accuracy, not a raw
    tool field (a tool's `candidate` can mean 'tested', not 'found').

      * headers  -> a HIGH/MEDIUM missing header (agent._process_generic_result)
      * xss      -> validated payload OR script/event-handler context; plain
                    html/attribute/json reflection is rejected (agent._process_xss_result)
      * default  -> candidate OR validated
    """
    if not isinstance(res, dict):
        return False
    if tool == "headers":
        return any(isinstance(h, dict) and h.get("severity") in ("high", "medium")
                   for h in (res.get("missing_headers") or []))
    if tool in ("xss", "dom_xss"):
        refl = res.get("reflection") or {}
        ev = res.get("evidence") or {}
        return bool(ev.get("payload_validated") or refl.get("script_context")
                    or refl.get("event_handler"))
    return bool(res.get("candidate") or res.get("validated"))


def _metrics(tp, fp, fn, tn):
    total = tp + fp + fn + tn
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fp_rate = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / total if total else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn, "total": total,
        "precision": round(precision, 3), "recall": round(recall, 3),
        "f1": round(f1, 3), "fp_rate": round(fp_rate, 3),
        "accuracy": round(accuracy, 3),
    }


async def run_benchmark(cases=None):
    """Run the corpus and return {"cases": [...per-case...], "metrics": {...}}."""
    cases = cases or CASES
    from scope.manager import ScopeManager
    from tools.registry import ToolRegistry

    # Force SQLi's NATIVE error/time detection (disable the external sqlmap
    # binary) so the benchmark is deterministic and fast — sqlmap is a separate,
    # slow, external engine, out of scope for a repeatable accuracy gate.
    from tools.sqli import SQLiTool
    from tools.ssrf import SSRFTool
    _saved_sqlmap = SQLiTool._sqlmap_bin
    SQLiTool._sqlmap_bin = ""
    # Likewise disable the external SSRF engines (SSRFmap/SeeSURF/Gopherus) so
    # the benchmark exercises the NATIVE detection + OAST path deterministically.
    _saved_ssrf = (SSRFTool._ssrfmap_bin, SSRFTool._seesurf_bin, SSRFTool._gopherus_bin)
    SSRFTool._ssrfmap_bin = SSRFTool._seesurf_bin = SSRFTool._gopherus_bin = ""

    scope = ScopeManager(allowed_hosts=["127.0.0.1"], scan_mode="deep")
    registry = ToolRegistry.register_all_defaults(scope)

    # OAST collaborator (loopback) so the blind-SSRF case can be confirmed
    # out-of-band, end to end, with no external infrastructure.
    from oast import OASTServer, OASTClient
    _oast = OASTServer().start()
    scope.oast = OASTClient(server=_oast, poll_tries=10, poll_delay=0.1)

    results = []
    tp = fp = fn = tn = 0
    try:
        with benchmark_apps() as (vuln_url, safe_url):
            base = {"vuln": vuln_url, "safe": safe_url}
            for c in cases:
                tool = registry.get(c.tool)
                url = base[c.app] + c.path
                flagged = False
                error = None
                if tool is None:
                    error = "tool not registered"
                else:
                    try:
                        res = await _call_tool(tool, url, c.param)
                        flagged = _reported(c.tool, res)
                    except Exception as exc:
                        error = f"{type(exc).__name__}: {exc}"
                if c.vulnerable and flagged:
                    outcome, hit = "TP", True
                    tp += 1
                elif c.vulnerable and not flagged:
                    outcome, hit = "FN", False
                    fn += 1
                elif (not c.vulnerable) and flagged:
                    outcome, hit = "FP", False
                    fp += 1
                else:
                    outcome, hit = "TN", True
                    tn += 1
                results.append({
                    "id": c.id, "tool": c.tool, "owasp": c.owasp,
                    "expected_vulnerable": c.vulnerable, "flagged": flagged,
                    "outcome": outcome, "correct": hit, "error": error, "note": c.note,
                })
    finally:
        SQLiTool._sqlmap_bin = _saved_sqlmap
        SSRFTool._ssrfmap_bin, SSRFTool._seesurf_bin, SSRFTool._gopherus_bin = _saved_ssrf
        _oast.stop()
    return {"cases": results, "metrics": _metrics(tp, fp, fn, tn)}


def render_report(result) -> str:
    m = result["metrics"]
    out = ["Cybrient detection-accuracy benchmark", "=" * 72]
    out.append(f"{'CASE':<22}{'OWASP':<7}{'EXPECT':<9}{'GOT':<9}{'RESULT'}")
    out.append("-" * 72)
    for c in result["cases"]:
        exp = "VULN" if c["expected_vulnerable"] else "safe"
        got = "flag" if c["flagged"] else "quiet"
        mark = "ok " if c["correct"] else "XX "
        line = f"{c['id']:<22}{c['owasp']:<7}{exp:<9}{got:<9}{mark}{c['outcome']}"
        if c["error"]:
            line += f"  !{c['error']}"
        out.append(line)
    out.append("=" * 72)
    out.append(
        f"TP={m['tp']}  FP={m['fp']}  FN={m['fn']}  TN={m['tn']}  (n={m['total']})")
    out.append(
        f"precision={m['precision']}  recall={m['recall']}  F1={m['f1']}  "
        f"false-positive-rate={m['fp_rate']}  accuracy={m['accuracy']}")
    out.append("=" * 72)
    out.append("Scope: black-box detectors across A01/A02/A03/A05 on a labelled "
               "loopback corpus. Not a claim about categories this corpus does "
               "not exercise (see `cybrient coverage`).")
    return "\n".join(out)
