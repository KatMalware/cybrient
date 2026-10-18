"""Tests for provider capability discovery + request adapters + LLM config.

Offline — no network, no live completions.

    PYTHONPATH=. python tests/test_provider_adapters.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llm import adapters as AD
from llm.adapters import detect_provider, capabilities_for, RequestAdapter
from llm import llm_config as CFG

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


def test_detect_provider():
    cases = {
        ("anthropic/claude-x", ""): AD.ANTHROPIC,
        ("openai/gpt-4o", ""): AD.OPENAI,
        ("gemini/gemini-2.0", ""): AD.GEMINI,
        ("openrouter/google/gemma:free", ""): AD.OPENROUTER,
        ("groq/qwen", ""): AD.GROQ,
        ("ollama/llama3.2", ""): AD.OLLAMA,
        ("local-model", "http://localhost:1234/v1"): AD.LMSTUDIO,
        ("served-model", "http://localhost:8000/v1"): AD.VLLM,
        ("some-model", "http://my-inference.internal/v1"): AD.CUSTOM,
        ("mystery-model", ""): AD.UNKNOWN,
    }
    for (model, base), expected in cases.items():
        got = detect_provider(model, base)
        check(got == expected, f"detect {model!r}@{base or '-'} → {expected} (got {got})")


def test_capabilities_defaults_and_overrides():
    oai = capabilities_for("openai/gpt-4o")
    check(oai.supports_tools and oai.context_limit >= 128000,
          "openai caps: tools + large context")
    lms = capabilities_for("x", "http://localhost:1234/v1")
    check(lms.supports_tools is False and lms.openai_compatible,
          "lmstudio default: no tool calling, OpenAI-compatible")
    unk = capabilities_for("mystery")
    check(unk.source == "default", "unknown provider marked source=default (assumed)")

    ov = capabilities_for("mystery", overrides={"supports_tools": True,
                                                "context_limit": 40000})
    check(ov.supports_tools and ov.context_limit == 40000 and ov.source == "config",
          "config overrides apply and mark source=config")
    check("sk-" not in ov.redacted(), "capability summary carries no secrets")


def test_request_adapter():
    # Tool-capable provider → send tools; output capped at ctx/4.
    oai = RequestAdapter(capabilities_for("openai/gpt-4o"))
    p = oai.params(want_tools=True, requested_max_tokens=4096)
    check(p["send_tools"] is True and p["tools_dropped"] is False, "openai → tools sent")
    check(p["max_tokens"] == 4096, "openai output within ctx/4 (not reduced)")

    # Non-tool provider → drop tools, signal fallback to text mode.
    lms = RequestAdapter(capabilities_for("x", "http://localhost:1234/v1"))
    pl = lms.params(want_tools=True, requested_max_tokens=4096)
    check(pl["send_tools"] is False and pl["tools_dropped"] is True,
          "lmstudio → tools dropped (planner falls back to text mode)")

    # Small context window caps output tokens.
    tiny = RequestAdapter(capabilities_for("mystery", overrides={"context_limit": 4000}))
    pt = tiny.params(want_tools=False, requested_max_tokens=4096)
    check(pt["max_tokens"] == 1000, "small context caps max_tokens to ctx/4 (1000)")


def test_llm_config_env_and_validate():
    env = {"CYBRIENT_LLM": "openai/gpt-4o", "CYBRIENT_LLM_TIMEOUT": "45",
           "CYBRIENT_LLM_RETRIES": "2", "CYBRIENT_API_KEY": "sk-SECRET-abcd1234",
           "CYBRIENT_SUPPORTS_TOOLS": "0"}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        cfg = CFG.load_llm_config()
    finally:
        for k, v in old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)

    check(cfg["model"] == "openai/gpt-4o" and cfg["timeout"] == 45.0
          and cfg["retries"] == 2, "config reads model/timeout/retries from env")
    check(cfg["supports_tools"] is False, "capability override parsed from env")
    ok, msgs = CFG.validate(cfg)
    check(ok, "valid config passes validate()")
    summary = CFG.redacted_summary(cfg)
    check("sk-SECRET-abcd1234" not in summary and "…1234" in summary,
          "redacted_summary masks the API key")

    bad = CFG.load_llm_config.__wrapped__ if hasattr(CFG.load_llm_config, "__wrapped__") else None
    ok2, msgs2 = CFG.validate({"model": "", "timeout": 0, "retries": -1})
    check(not ok2 and any("No model" in m for m in msgs2),
          "invalid config fails validate() with clear messages")


def test_provider_integration_offline():
    from llm.provider import LLMProvider
    p = LLMProvider(model="openai/gpt-4o")
    check(p.capabilities is not None and p.capabilities.provider == "openai",
          "LLMProvider computes capabilities on init")
    check("tools=True" in p.capability_summary(), "capability_summary reports tool support")


if __name__ == "__main__":
    test_detect_provider()
    test_capabilities_defaults_and_overrides()
    test_request_adapter()
    test_llm_config_env_and_validate()
    test_provider_integration_offline()
    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL PROVIDER-ADAPTER TESTS PASSED ✅")
