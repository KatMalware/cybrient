"""Integration: the planning engine drives the live planner + learns from results.

    PYTHONPATH=. python tests/test_engine_integration.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scope.manager import ScopeManager
from tools.registry import ToolRegistry
from agent.state import AgentState
from agent.planner import Planner
from agent import planning_engine as PE

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


TARGET = "http://127.0.0.1"
SURFACE = {
    "forms": [{"action": f"{TARGET}/login", "method": "POST",
               "parameters": ["email", "password"]}],
    "api_inventory": [{"url": f"{TARGET}/search", "method": "GET",
                       "query_parameters": ["q"]}],
    "api_endpoints": ["/style.css"], "pages": [], "endpoints": [],
}


def _planner():
    reg = ToolRegistry.register_all_defaults(ScopeManager(["127.0.0.1"]))
    p = Planner(llm_provider=None, tool_registry=reg)
    p._identities = 0
    return p


def _state():
    st = AgentState(TARGET)
    st.attack_surface.update(SURFACE)
    return st


def test_engine_drives_selection():
    p, st = _planner(), _state()
    action = p._context_aware_action(st, st.attack_surface.summary())
    check(action is not None, "engine produced a context-aware action")
    check("_hyp_id" in action, "action carries a hypothesis id for feedback")
    check(action["tool"] in ("sqli", "nosqli", "auth", "xss", "csrf"),
          f"engine picked a policy-approved tool ({action['tool']})")
    # Static asset must never be targeted.
    check(not action["arguments"]["url"].endswith(".css"),
          "engine never targets the static .css asset")
    check(getattr(p, "_engine", None) is not None, "planner created a live engine")


def test_feedback_updates_engine_and_progresses():
    p, st = _planner(), _state()
    a1 = p._context_aware_action(st, st.attack_surface.summary())
    hid = a1["_hyp_id"]
    # Simulate the agent recording the action + result.
    st.mark_attempted(tool=a1["tool"], url=a1["arguments"]["url"],
                      parameter=a1["arguments"].get("parameter", "-"),
                      method=a1["arguments"].get("method", "GET"))
    p.record_engine_result(hid, {"success": True, "validated": True,
                                 "verification": "confirmed"})
    check(p._engine.hypotheses[hid].status == PE.CONFIRMED,
          "feedback marked the hypothesis CONFIRMED in the engine")

    # Next selection must be a DIFFERENT, un-attempted test (progression).
    a2 = p._context_aware_action(st, st.attack_surface.summary())
    check(a2 is not None and a2["_hyp_id"] != hid,
          "engine advances to a different hypothesis (no re-pick)")


def test_budget_caps_live_selection():
    p, st = _planner(), _state()
    p._request_budget = 6  # tiny budget forces an early stop
    picked = 0
    for _ in range(40):
        a = p._context_aware_action(st, st.attack_surface.summary())
        if a is None:
            break
        picked += 1
        st.mark_attempted(tool=a["tool"], url=a["arguments"]["url"],
                          parameter=a["arguments"].get("parameter", "-"),
                          method=a["arguments"].get("method", "GET"))
        p.record_engine_result(a["_hyp_id"], {"success": True})
    check(picked >= 1, "at least one action selected under a tiny budget")
    check(p._engine.budget.spent <= p._engine.budget.max_requests
          + max(PE._COST.values()),
          "live selection respects the request budget")


if __name__ == "__main__":
    test_engine_drives_selection()
    test_feedback_updates_engine_and_progresses()
    test_budget_caps_live_selection()
    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL ENGINE-INTEGRATION TESTS PASSED ✅")
