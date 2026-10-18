"""Regression suite for XSS evidence-based validation (precision/recall).

Measures the true-positive and false-positive behaviour of the XSS tool AND the
agent-side finding gate against a controlled local mock app. Run directly:

    PYTHONPATH=. python tests/test_xss_validation.py

Exit code 0 = all assertions passed, 1 = a regression.
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scope.manager import ScopeManager
from tools.xss import XSSTool
from agent.agent import PentestAgent
from agent.state import AgentState
from tests.mocks.vuln_app import start_mock_server


# Each case: (endpoint, param, expect_tool_validated, expect_agent_finding)
CASES = [
    ("/reflect", "q", True, True),    # TP: raw HTML reflection → confirmed
    ("/safe", "q", False, False),     # FP guard: entity-encoded reflection
    ("/api", "q", False, False),      # FP guard: JSON echo (not executable)
    ("/textarea", "q", False, False), # FP guard: inert <textarea> context
]


class _StubAgent:
    """Minimal carrier so we can exercise the real PentestAgent gating code
    (_process_xss_result) without constructing the whole agent/LLM stack."""
    def __init__(self, target):
        self.target = target
        self.state = AgentState(target)


def _gate(result, target):
    stub = _StubAgent(target)
    PentestAgent._process_xss_result(stub, result)
    return stub.state.findings  # list of Finding


async def _run():
    base, httpd = start_mock_server()
    scope = ScopeManager(["127.0.0.1"])
    tool = XSSTool(scope)

    tp = fp = tn = fn = 0
    failures = []

    try:
        for path, param, exp_validated, exp_finding in CASES:
            url = f"{base}{path}?{param}=seed"
            result = await tool.execute(url=url, parameter=param)
            got_validated = bool(result.get("validated"))
            findings = _gate(result, base)
            got_finding = len(findings) > 0

            ok = (got_validated == exp_validated) and (got_finding == exp_finding)
            status = "PASS" if ok else "FAIL"
            print(f"  [{status}] {path:10s} tool.validated={got_validated!s:5} "
                  f"agent.finding={got_finding!s:5} "
                  f"(expected validated={exp_validated}, finding={exp_finding})")
            if not ok:
                failures.append(path)

            # Confusion matrix on the agent-level finding decision.
            if exp_finding and got_finding:
                tp += 1
            elif exp_finding and not got_finding:
                fn += 1
            elif (not exp_finding) and got_finding:
                fp += 1
            else:
                tn += 1

            # Confirmed findings must carry reproducible evidence.
            if got_finding:
                f0 = findings[0]
                if f0.verification == "confirmed" and not (f0.request_data and f0.response_data):
                    failures.append(f"{path}: confirmed finding missing evidence")
                    print(f"       [FAIL] confirmed finding has no request/response evidence")
    finally:
        httpd.shutdown()

    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    print("\n  " + "-" * 52)
    print(f"  Test cases: {total}  |  TP={tp} FP={fp} TN={tn} FN={fn}")
    print(f"  Precision={precision:.2f}  Recall={recall:.2f}  FP-rate={fpr:.2f}")
    print("  " + "-" * 52)

    assert not failures, f"Regressions: {failures}"
    assert fp == 0, f"False positives detected: {fp}"
    assert tp == 1 and fn == 0, f"Missed the true positive (TP={tp}, FN={fn})"
    print("\n  ALL XSS VALIDATION TESTS PASSED ✅")


def test_xss_validation():
    asyncio.run(_run())


if __name__ == "__main__":
    try:
        test_xss_validation()
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
