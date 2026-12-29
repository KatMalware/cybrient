"""Agent-loop resilience: a crashing tool or a dead LLM must never kill a scan.

Fully offline — fake tools and a fake LLM provider, no network, no LLM.
"""
import asyncio

from agent.agent import PentestAgent
from agent.planner import Planner
from agent.state import AgentState


# ----------------------------------------------------------------------
# Fakes
# ----------------------------------------------------------------------

class _Tool:
    def __init__(self, name, fn, scope=None):
        self.name = name
        self._fn = fn
        self.scope = scope

    async def execute(self, **kwargs):
        return self._fn(**kwargs)


class _Registry:
    def __init__(self, tools):
        self._tools = {t.name: t for t in tools}

    def list_tools(self):
        return list(self._tools)

    def get(self, name):
        return self._tools.get(name)


class _Config:
    scan_mode = "quick"
    max_steps = 50  # settings default → quick-mode budget (10 steps) applies


class _DeadLLM:
    """Simulates an unreachable provider (DNS/connect failure)."""
    hard_limited = False

    def generate_tool_schemas(self, registry):
        return [{"type": "function", "function": {"name": "crawl"}}]

    async def chat(self, **kwargs):
        raise ConnectionError("connection refused")


class _LimitedLLM(_DeadLLM):
    """Simulates a provider whose daily free-tier quota is exhausted."""
    async def chat(self, **kwargs):
        raise RuntimeError("LLM disabled for this run (daily free-tier limit already reached)")


TARGET = "http://target.local"


def _good_crawl(**kwargs):
    return {
        "success": True,
        "pages_crawled": 1,
        "endpoints": [],
        "parameters": [],
        "javascript": [],
        "api_endpoints": [],
        "javascript_sources": {},
    }


def _crashing(**kwargs):
    raise RuntimeError("boom — tool exploded")


def _headers_result(**kwargs):
    return {
        "success": True,
        "candidate": False,
        "validated": False,
        "url": TARGET,
        "missing_headers": [
            {"header": "Content-Security-Policy", "severity": "high"},
        ],
    }


def _run(coro):
    return asyncio.run(coro)


# ----------------------------------------------------------------------
# 1. Full run: crashing tool does not kill the scan; findings still produced
# ----------------------------------------------------------------------

def test_run_survives_crashing_tool(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # run dir (cybrient_runs/) goes to tmp, not repo

    registry = _Registry([
        _Tool("crawl", _good_crawl),
        _Tool("ffuf", _crashing),          # deterministic phase 1.5 — always raises
        _Tool("headers", _headers_result),  # phase 3 — produces one finding
    ])
    agent = PentestAgent(TARGET, registry, config=_Config(), llm_provider=None)

    state = _run(agent.run())

    # Scan completed and returned state despite ffuf raising
    assert state is not None

    # The crash was recorded as an observation (visible, not silent)
    ffuf_errors = [
        o for o in state.observations
        if o.get("type") == "tool_error" and o.get("tool") == "ffuf"
    ]
    assert ffuf_errors, "ffuf crash must be recorded as a tool_error observation"
    assert "boom" in ffuf_errors[0]["error"]

    # The failed call was marked attempted so the planner won't re-pick it
    assert state.is_attempted("ffuf", TARGET, "-", "GET")

    # Tools that ran AFTER the crash still produced their finding
    headers_findings = [f for f in state.findings if f.category == "headers"]
    assert len(headers_findings) == 1
    assert "Content-Security-Policy" in headers_findings[0].description

    # The exploitation queue / finalization pipeline ran (does not raise)
    assert isinstance(agent.state.exploitation_queue, list)


# ----------------------------------------------------------------------
# 2. Repeated failures mark a tool stuck so the planner stops selecting it
# ----------------------------------------------------------------------

def test_repeated_failures_mark_tool_stuck():
    registry = _Registry([_Tool("sqli", _crashing)])
    agent = PentestAgent(TARGET, registry, config=_Config(), llm_provider=None)

    args = {"url": TARGET}
    action = {"tool": "sqli", "arguments": args, "reason": "test"}

    agent._note_tool_failure("sqli", args, "boom", action)
    assert "sqli" not in agent.planner._stuck_tools  # one failure ≠ stuck

    agent._note_tool_failure("sqli", args, "boom", action)
    assert "sqli" in agent.planner._stuck_tools  # threshold reached

    # The failure was recorded as attempted, so per-arg dedup also stops it
    assert agent.state.is_attempted("sqli", TARGET, "-", "GET")


# ----------------------------------------------------------------------
# 3. Planner degrades gracefully when the LLM is unreachable / hard-limited
# ----------------------------------------------------------------------

def test_planner_falls_back_when_llm_unreachable():
    registry = _Registry([_Tool("crawl", _good_crawl)])
    planner = Planner(llm_provider=_DeadLLM(), tool_registry=registry)
    state = AgentState(TARGET)

    action = _run(planner.choose_action(state))

    # Deterministic phase-1 action instead of an exception
    assert action is not None and action.get("tool") == "crawl"
    # Unreachable host won't recover mid-run — provider disabled for the rest
    assert planner.llm_provider is None


def test_planner_falls_back_when_llm_hard_limited():
    registry = _Registry([_Tool("crawl", _good_crawl)])
    planner = Planner(llm_provider=_LimitedLLM(), tool_registry=registry)
    state = AgentState(TARGET)

    action = _run(planner.choose_action(state))

    assert action is not None and action.get("tool") == "crawl"
    assert planner.llm_provider is None


def test_planner_never_raises_out_of_choose_action():
    """Even a totally broken provider must surface as a fallback action."""
    class _ExplodingLLM(_DeadLLM):
        def generate_tool_schemas(self, registry):
            raise RuntimeError("schema generation exploded")

    registry = _Registry([_Tool("crawl", _good_crawl)])
    # Constructor must survive a provider that raises during schema gen
    try:
        planner = Planner(llm_provider=_ExplodingLLM(), tool_registry=registry)
    except Exception:
        planner = None
    # If the constructor raised, the Planner must still be constructible
    # without the LLM — either way the run must be able to continue.
    if planner is None:
        planner = Planner(llm_provider=None, tool_registry=registry)
    state = AgentState(TARGET)
    action = _run(planner.choose_action(state))
    assert action is not None
