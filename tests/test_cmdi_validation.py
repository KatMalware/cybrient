"""Regression suite for command-injection evidence-based validation.

Measures execution-vs-reflection precision for the cmdi tool AND the agent-side
finding gate against a controlled local mock. Run directly:

    PYTHONPATH=. python tests/test_cmdi_validation.py

Exit 0 = all assertions passed, 1 = a regression.
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scope.manager import ScopeManager
from tools.cmdi import CommandInjectionTool
from agent.agent import PentestAgent
from agent.state import AgentState
from tests.mocks.vuln_app import start_mock_server


# (endpoint, param, expect_tool_validated, expect_agent_finding, note)
CASES = [
    ("/exec", "cmd", True, True, "shell executes echo (confirmed)"),
    ("/blind", "cmd", False, True, "time-based blind delay (suspected)"),
    ("/reflect-cmd", "cmd", False, False, "raw reflection, no execution"),
    ("/ping-ok", "host", False, False, "input ignored"),
]


class _StubAgent:
    """Minimal carrier to drive the real PentestAgent._process_generic_result
    without standing up the LLM/tool stack."""
    def __init__(self, target):
        self.target = target
        self.state = AgentState(target)
        self.tools = None

    def _dl_classify(self, result):
        return None


def _gate(tool_name, result, target):
    stub = _StubAgent(target)
    PentestAgent._process_generic_result(stub, tool_name, result)
    return stub.state.findings


async def _run():
    base, httpd = start_mock_server()
    scope = ScopeManager(["127.0.0.1"])
    tool = CommandInjectionTool(scope)

    tp = fp = tn = fn = 0
    failures = []

    try:
        for path, param, exp_validated, exp_finding, note in CASES:
            url = f"{base}{path}?{param}=seed"
            result = await tool.execute(url=url, parameter=param)
            got_validated = bool(result.get("validated"))
            findings = _gate("cmdi", result, base)
            got_finding = len(findings) > 0

            ok = (got_validated == exp_validated) and (got_finding == exp_finding)
            print(f"  [{'PASS' if ok else 'FAIL'}] {path:13s} validated={got_validated!s:5} "
                  f"finding={got_finding!s:5} :: {note}")
            if not ok:
                failures.append(path)

            if exp_finding and got_finding:
                tp += 1
            elif exp_finding and not got_finding:
                fn += 1
            elif (not exp_finding) and got_finding:
                fp += 1
            else:
                tn += 1

            # A confirmed (validated) finding must carry reproducible evidence.
            if got_finding and findings[0].verification == "confirmed":
                if not (findings[0].request_data and findings[0].response_data):
                    failures.append(f"{path}: confirmed finding missing evidence")
                    print("       [FAIL] confirmed finding has no request/response evidence")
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
    assert tp == 2 and fn == 0, f"Missed a true positive (TP={tp}, FN={fn})"
    print("\n  ALL CMDI VALIDATION TESTS PASSED ✅")


def test_cmdi_validation():
    asyncio.run(_run())


if __name__ == "__main__":
    try:
        test_cmdi_validation()
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
