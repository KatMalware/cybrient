"""Prompt/context token-budget trimming (keeps requests under a model's limit).

Regression for the Groq/free-tier "Request too large" overflow: the planner
sent a ~6k-token system prompt + full context + 49 tool schemas, blowing past
small per-minute/context token budgets. build_context now scales to a budget
and render_system_prompt has a compact mode.
"""
from llm.prompts import (
    build_context,
    render_system_prompt,
    estimate_tokens,
    COMPACT_SYSTEM_PROMPT,
)


class _F:
    def __init__(self, sev, title, url, param):
        self.severity, self.title, self.url, self.parameter = sev, title, url, param


class _State:
    target = "http://target.local"

    def __init__(self):
        self.actions = [
            {"tool": "sqli", "arguments": {"url": "http://t/a?x=1" + "y" * 150, "parameter": "x"}}
            for _ in range(40)
        ]
        self.findings = [
            _F("high", "Finding %d with a fairly long descriptive title" % i,
               "http://t/some/deep/path/" + "z" * 90, "param%d" % i)
            for i in range(30)
        ]
        self.thoughts = [{"thought": "engine reasoning line " + "w" * 120} for _ in range(10)]

    def finding_count(self):
        return len(self.findings)


def _surface():
    return {
        "parameters": ["param%d" % i for i in range(200)],
        "forms": [{"action": "/form%d" % i, "method": "POST", "parameters": ["a", "b", "c"]}
                  for i in range(30)],
        "api_inventory": [{"method": "GET", "url": "/api/%d" % i, "query_parameters": ["q"]}
                          for i in range(25)],
    }


def test_context_respects_char_budget():
    st, surface = _State(), _surface()
    for budget in (3000, 4000, 8000):
        ctx = build_context(st, surface, ["tool"] * 49, max_chars=budget)
        assert len(ctx) <= budget, f"budget {budget}: got {len(ctx)}"
        # The INSTRUCTIONS tail must survive trimming — the model needs it.
        assert "INSTRUCTIONS:" in ctx
        assert "Decide the next action." in ctx


def test_tighter_budget_is_smaller():
    st, surface = _State(), _surface()
    big = build_context(st, surface, ["t"] * 49, max_chars=8000)
    small = build_context(st, surface, ["t"] * 49, max_chars=3000)
    assert len(small) < len(big)


def test_unbounded_is_backward_compatible():
    # No max_chars → original un-trimmed behaviour (no exception, full sections).
    st, surface = _State(), _surface()
    ctx = build_context(st, surface, ["t"] * 49)
    assert "TARGET:" in ctx and "INSTRUCTIONS:" in ctx


def test_compact_system_prompt_is_much_smaller():
    full = render_system_prompt(target="http://t", instruction="scan it")
    compact = render_system_prompt(target="http://t", instruction="scan it", compact=True)
    assert estimate_tokens(compact) < estimate_tokens(full)
    assert estimate_tokens(compact) < 400          # genuinely small
    assert "http://t" in compact                    # target still injected
    assert "scan it" in compact                     # instruction still carried
    assert COMPACT_SYSTEM_PROMPT.split("\n")[0] in compact


def test_estimate_tokens_monotonic():
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("a" * 400) == 100
