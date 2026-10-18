"""Tests for the multi-step workflow-BOLA executor (create-as-A → read-as-B).

    PYTHONPATH=. python tests/test_workflow_bola.py
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scope.manager import ScopeManager
from auth.profiles import AuthProfile
from tools.workflow_bola import WorkflowBolaTool
from tests.mocks.vuln_app import start_mock_server

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


A = AuthProfile("identity1", "bearer", "Authorization", "Bearer tokenA")
B = AuthProfile("identity2", "bearer", "Authorization", "Bearer tokenB")


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro) \
        if False else asyncio.run(coro)


def test_confirmed_workflow_bola():
    async def go():
        base, httpd = start_mock_server()
        scope = ScopeManager(["127.0.0.1"])
        try:
            tool = WorkflowBolaTool(scope, identities=[A, B], opt_in=True)
            return await tool.execute(
                create_url=f"{base}/api/orders",
                read_url=f"{base}/api/orders/0")  # template; id gets substituted
        finally:
            httpd.shutdown()
    res = asyncio.run(go())
    check(res["verification"] == "confirmed" and res["validated"] is True,
          "vulnerable workflow → CONFIRMED BOLA (B read A's created object, marker matched)")
    check("marker_in_B=True" in res["evidence"]["response_snippet"],
          "evidence records the marker was found in identity B's response")
    check("cleanup=deleted" in res["evidence"]["response_snippet"],
          "created object was cleaned up afterwards")


def test_safe_workflow_not_vulnerable():
    async def go():
        base, httpd = start_mock_server()
        scope = ScopeManager(["127.0.0.1"])
        try:
            tool = WorkflowBolaTool(scope, identities=[A, B], opt_in=True)
            return await tool.execute(
                create_url=f"{base}/api/safeorders",
                read_url=f"{base}/api/safeorders/0")
        finally:
            httpd.shutdown()
    res = asyncio.run(go())
    check(res["verification"] == "not_vulnerable" and res["candidate"] is False,
          "safe workflow (owner-only read) → not_vulnerable")


def test_opt_in_required():
    async def go():
        base, httpd = start_mock_server()
        scope = ScopeManager(["127.0.0.1"])
        try:
            tool = WorkflowBolaTool(scope, identities=[A, B], opt_in=False)
            return await tool.execute(create_url=f"{base}/api/orders",
                                      read_url=f"{base}/api/orders/0")
        finally:
            httpd.shutdown()
    res = asyncio.run(go())
    check(res["verification"] == "blocked" and res["candidate"] is False,
          "no opt-in → BLOCKED (state-changing create never runs by default)")


def test_two_identities_required():
    async def go():
        base, httpd = start_mock_server()
        scope = ScopeManager(["127.0.0.1"])
        try:
            tool = WorkflowBolaTool(scope, identities=[A], opt_in=True)
            return await tool.execute(create_url=f"{base}/api/orders",
                                      read_url=f"{base}/api/orders/0")
        finally:
            httpd.shutdown()
    res = asyncio.run(go())
    check(res["verification"] == "not_tested",
          "single identity → not_tested (never claimed)")


def test_scope_enforced():
    async def go():
        tool = WorkflowBolaTool(ScopeManager(["127.0.0.1"]), identities=[A, B], opt_in=True)
        return await tool.execute(create_url="http://evil.test/api/orders",
                                  read_url="http://evil.test/api/orders/0")
    res = asyncio.run(go())
    check(res["success"] is False and "outside scope" in res["error"],
          "out-of-scope workflow target rejected")


if __name__ == "__main__":
    test_confirmed_workflow_bola()
    test_safe_workflow_not_vulnerable()
    test_opt_in_required()
    test_two_identities_required()
    test_scope_enforced()
    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL WORKFLOW-BOLA TESTS PASSED ✅")
