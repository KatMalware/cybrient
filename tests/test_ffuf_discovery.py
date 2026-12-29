"""Regression suite for the ffuf content-discovery tool.

Verifies: (1) ffuf finds hidden endpoints the crawler can't reach, (2) results
merge into the attack surface so later phases test them, (3) scope is enforced,
and (4) the deterministic planner runs ffuf right after the crawl.

    PYTHONPATH=. python tests/test_ffuf_discovery.py
"""
import asyncio
import os
import shutil
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scope.manager import ScopeManager
from tools.ffuf_runner import FFUFTool
from agent.state import AgentState
from agent.planner import Planner
from tests.mocks.vuln_app import start_mock_server

EXPECTED_HIDDEN = {"/admin", "/backup", "/.env", "/api/users", "/config.json"}


def test_scope_enforced():
    async def _run():
        tool = FFUFTool(ScopeManager(["127.0.0.1"]))
        res = await tool.execute(url="http://evil.example/")
        assert res["success"] is False and "outside scope" in res["error"]
    asyncio.run(_run())
    print("  ✓ scope enforced (out-of-scope target rejected)")


@pytest.mark.skipif(shutil.which("ffuf") is None,
                    reason="ffuf binary not installed on this system")
def test_discovery_and_surface_merge():
    async def _run():
        base, httpd = start_mock_server()
        try:
            tool = FFUFTool(ScopeManager(["127.0.0.1"]))
            res = await tool.execute(url=base, timeout=60)
        finally:
            httpd.shutdown()

        assert res["success"] is True, res
        found = set(res["api_endpoints"])
        missing = EXPECTED_HIDDEN - found
        assert not missing, f"ffuf missed hidden endpoints: {missing} (found {found})"
        print(f"  ✓ discovered {res['count']} endpoints incl. all hidden: {sorted(EXPECTED_HIDDEN)}")

        # The result must merge into the attack surface (so later phases test it).
        state = AgentState(base)
        state.add_observation({"type": "tool_result", "tool": "ffuf", "result": res})
        surface = state.attack_surface.summary()
        surf_eps = set(surface.get("api_endpoints", []))
        assert EXPECTED_HIDDEN <= surf_eps, (
            f"hidden endpoints not merged into surface: {EXPECTED_HIDDEN - surf_eps}"
        )
        print("  ✓ discovered endpoints merged into attack_surface.api_endpoints")

    asyncio.run(_run())


def test_planner_runs_ffuf_after_crawl():
    """After crawl is attempted, the deterministic planner's next pick is ffuf."""
    state = AgentState("http://127.0.0.1:3000")
    planner = Planner(llm_provider=None, tool_registry=None)

    first = planner._fallback_action(state)
    assert first["tool"] == "crawl", f"expected crawl first, got {first['tool']}"

    # Mark crawl attempted exactly as the agent does post-execution.
    state.mark_attempted(tool="crawl", url=state.target)
    nxt = planner._fallback_action(state)
    assert nxt["tool"] == "ffuf", f"expected ffuf right after crawl, got {nxt['tool']}"
    print("  ✓ planner runs ffuf immediately after the crawl (Phase 1.5)")


if __name__ == "__main__":
    if not (shutil.which("ffuf") or os.path.exists("/usr/bin/ffuf")):
        print("  ⚠ ffuf binary not installed — skipping discovery assertions.")
        test_scope_enforced()
        test_planner_runs_ffuf_after_crawl()
        print("\n  (install ffuf to run the full discovery test)")
        sys.exit(0)
    try:
        test_scope_enforced()
        test_discovery_and_surface_merge()
        test_planner_runs_ffuf_after_crawl()
        print("\n  ALL FFUF DISCOVERY TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
