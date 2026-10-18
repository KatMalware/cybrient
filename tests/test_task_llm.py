"""Tests for task-routed LLM dispatch (offline, mock providers — no network).

    PYTHONPATH=. python tests/test_task_llm.py
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llm.router import ModelRouter
from llm.tasks import TaskLLM

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


class MockProvider:
    """Records calls and returns a canned text reply (no network)."""
    def __init__(self, model, reply):
        self.model = model
        self.reply = reply
        self.calls = 0

    async def chat(self, messages, tools=None, tool_choice="auto"):
        self.calls += 1
        self.last_messages = messages
        return {"type": "text", "content": self.reply}


def _router_with(mocks: dict, default="m-default", overrides=None):
    r = ModelRouter(default_model=default, overrides=overrides or {})
    r._providers.update(mocks)  # inject mocks so provider_for returns them
    return r


def test_classify_routes_to_classify_model():
    cheap = MockProvider("m-cheap", "This endpoint is a login page.")
    r = _router_with({"m-cheap": cheap, "m-default": MockProvider("m-default", "x")},
                     overrides={"classify": "m-cheap"})
    cls, prov = asyncio.run(TaskLLM(r).classify_endpoint("POST /login email,password",
                                                         fallback="unknown"))
    check(cheap.calls == 1, "classify task used the CLASSIFY model (m-cheap)")
    check(cls == "login" and prov == "llm:m-cheap", "classify parsed 'login' from the reply")


def test_verify_routes_and_clamps():
    strong = MockProvider("m-strong", "confirmed")
    r = _router_with({"m-strong": strong, "m-default": MockProvider("m-default", "x")},
                     overrides={"verify": "m-strong", "plan": "m-default"})
    tl = TaskLLM(r)
    check(tl.has_distinct_verify(), "distinct verify model detected")
    # LLM says 'confirmed' but the tool only had 'suspected' → must NOT upgrade.
    v = asyncio.run(tl.verify_finding("suspected", "reflection seen, unauth 401"))
    check(strong.calls == 1, "verify task used the VERIFY model (m-strong)")
    check(v == "suspected", "FP clamp: LLM cannot upgrade suspected → confirmed")

    # LLM downgrade is allowed.
    strong.reply = "inconclusive"
    v2 = asyncio.run(tl.verify_finding("suspected", "weak signal"))
    check(v2 == "inconclusive", "verify may DOWNGRADE suspected → inconclusive")


def test_other_tasks_route():
    report = MockProvider("m-report", "Executive summary: 1 high finding.")
    analyze = MockProvider("m-analyze", "The response indicates reflection.")
    hypo = MockProvider("m-hypo", "- test sqli on q\n- test xss on q")
    r = _router_with({"m-report": report, "m-analyze": analyze, "m-hypo": hypo,
                      "m-default": MockProvider("m-default", "x")},
                     overrides={"report": "m-report", "analyze": "m-analyze",
                                "hypothesize": "m-hypo"})
    tl = TaskLLM(r)
    asyncio.run(tl.generate_report("1 high"))
    asyncio.run(tl.analyze_evidence("HTTP 200 reflection"))
    asyncio.run(tl.generate_hypotheses("search endpoint with q"))
    check(report.calls == 1 and analyze.calls == 1 and hypo.calls == 1,
          "report/analyze/hypothesize each routed to their own model")


def test_fallback_without_router():
    tl = TaskLLM(router=None)
    cls, prov = asyncio.run(tl.classify_endpoint("GET /x", fallback="search"))
    check(cls == "search" and prov == "rule-based",
          "no router → classify falls back to the rule-based result")
    check(asyncio.run(tl.verify_finding("suspected", "x")) is None,
          "no router → verify is a no-op (None)")
    check(tl.has_distinct_verify() is False, "no router → no distinct verify model")


def test_single_model_no_distinct_verify():
    r = _router_with({"m-default": MockProvider("m-default", "x")})  # no overrides
    check(TaskLLM(r).has_distinct_verify() is False,
          "single-model config → verify not distinct (avoids doubling calls)")


if __name__ == "__main__":
    test_classify_routes_to_classify_model()
    test_verify_routes_and_clamps()
    test_other_tasks_route()
    test_fallback_without_router()
    test_single_model_no_distinct_verify()
    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL TASK-LLM TESTS PASSED ✅")
