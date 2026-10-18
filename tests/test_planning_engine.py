"""Tests for the hypothesis-driven planning engine (offline, no LLM/network).

    PYTHONPATH=. python tests/test_planning_engine.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent import planning_engine as PE
from agent.planning_engine import PlanningEngine

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


# A surface with varied endpoint types so plans differ per endpoint.
SURFACE = {
    "forms": [
        {"action": "http://t/login", "method": "POST",
         "parameters": ["email", "password", "submit"]},
    ],
    "api_inventory": [
        {"url": "http://t/search", "method": "GET", "query_parameters": ["q"]},
    ],
    "api_endpoints": ["/admin", "/style.css", "/api/records"],
    "pages": [], "endpoints": [],
}


def _engine(identities=0, budget=200):
    e = PlanningEngine("http://t", identities=identities, max_requests=budget)
    e.ingest(SURFACE)
    return e


def test_ingest_is_context_aware():
    e = _engine()
    classes = {(h.endpoint_class, h.vuln_class) for h in e.hypotheses.values()}
    # Search endpoint → xss + sqli hypotheses.
    check(("search", "xss") in classes and ("search", "sqli") in classes,
          "search endpoint → xss + sqli hypotheses")
    # Login → auth + sqli, never bola.
    check(("login", "auth") in classes and ("login", "sqli") in classes,
          "login endpoint → auth + sqli hypotheses")
    # Static asset → NO hypotheses at all.
    check(not any(h.endpoint_url.endswith(".css") for h in e.hypotheses.values()),
          "static .css → no hypotheses (not attacked)")
    # BOLA on /api/records is BLOCKED without identities (recorded, not run).
    bola = [h for h in e.hypotheses.values() if h.vuln_class == "bola"]
    check(bola and all(h.status == PE.BLOCKED for h in bola),
          "object endpoint → bola hypothesis BLOCKED without identities")


def test_blocked_never_selected():
    e = _engine(identities=0)
    picks, seen = [], set()
    while True:
        a = e.next_action()
        if a is None:
            break
        picks.append(a["tool"])
        # resolve each as refuted so the loop terminates
        e.record_result(a["hypothesis_id"], {"success": True})
        seen.add(a["hypothesis_id"])
    check("bola" not in picks, "blocked BOLA is never selected for execution")
    check(e.summary()[PE.BLOCKED] >= 1, "blocked hypothesis still counted in summary")


def test_ranking_prefers_high_impact_cheap():
    e = _engine()
    a = e.next_action()
    # First pick should be a high-impact hypothesis (sqli/auth/cmdi-ish),
    # never a low-impact one like headers/fingerprint while big ones wait.
    check(a["tool"] in ("sqli", "auth", "nosqli"),
          f"highest-value hypothesis selected first (got {a['tool']})")


def test_confirm_refute_and_adaptive():
    e = _engine()
    # Find the search-sqli hypothesis and confirm it.
    sqli_id = next(h.id for h in e.hypotheses.values()
                   if h.vuln_class == "sqli" and h.endpoint_class == "search")
    nosqli = next(h for h in e.hypotheses.values()
                  if h.vuln_class == "nosqli" and h.endpoint_class == "search")
    before = nosqli.confidence
    e.record_result(sqli_id, {"success": True, "validated": True,
                              "verification": "confirmed"})
    check(e.hypotheses[sqli_id].status == PE.CONFIRMED, "validated result → CONFIRMED")
    check(nosqli.confidence > before,
          "adaptive: confirmed sqli raises sibling nosqli confidence on same endpoint")

    # A clean negative refutes and does NOT spawn variants.
    xss_id = next(h.id for h in e.hypotheses.values()
                  if h.vuln_class == "xss" and h.endpoint_class == "search")
    n_before = len(e.hypotheses)
    e.record_result(xss_id, {"success": True, "candidate": False})
    check(e.hypotheses[xss_id].status == PE.REFUTED, "negative result → REFUTED")
    check(len(e.hypotheses) == n_before,
          "refuted hypothesis spawns NO payload-variation hypotheses")
    # Refuted is never re-selected.
    for _ in range(50):
        a = e.next_action()
        if a is None:
            break
        check(a["hypothesis_id"] != xss_id, "refuted hypothesis never re-selected")
        e.record_result(a["hypothesis_id"], {"success": True})


def test_suspected_and_buckets():
    e = _engine()
    a = e.next_action()
    e.record_result(a["hypothesis_id"], {"success": True, "candidate": True,
                                         "verification": "suspected"})
    check(e.hypotheses[a["hypothesis_id"]].status == PE.SUSPECTED,
          "candidate-only result → SUSPECTED (not confirmed)")
    s = e.summary()
    check(s[PE.SUSPECTED] >= 1 and "total" in s, "summary buckets include suspected + total")


def test_budget_stops_selection():
    e = _engine(budget=5)   # tiny budget
    spent_any = False
    reason_stop = None
    for _ in range(100):
        a = e.next_action()
        if a is None:
            # last trace entry should explain the stop
            reason_stop = e.trace[-1]["msg"]
            break
        spent_any = True
        # don't resolve — let budget be the limiter
    check(spent_any, "engine ran at least one action under a small budget")
    check(reason_stop and "budget" in reason_stop.lower(),
          f"selection stops with a budget reason (got: {reason_stop})")
    check(e.budget.spent <= e.budget.max_requests + max(PE._COST.values()),
          "budget is respected (no runaway spend)")


def test_trace_report():
    e = _engine()
    e.next_action()
    rep = e.trace_report()
    check("PLANNER TRACE" in rep and "[select" in rep,
          "trace report renders observations/selections")


if __name__ == "__main__":
    test_ingest_is_context_aware()
    test_blocked_never_selected()
    test_ranking_prefers_high_impact_cheap()
    test_confirm_refute_and_adaptive()
    test_suspected_and_buckets()
    test_budget_stops_selection()
    test_trace_report()
    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL PLANNING-ENGINE TESTS PASSED ✅")
