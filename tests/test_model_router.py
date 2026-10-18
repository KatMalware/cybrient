"""Tests for the task-specific model router (offline — no LLM calls).

    PYTHONPATH=. python tests/test_model_router.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llm.router import ModelRouter, TASKS

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


def test_single_model_for_everything():
    r = ModelRouter(default_model="ollama/llama3.2")
    check(all(r.model_for(t) == "ollama/llama3.2" for t in TASKS),
          "no overrides → one default model serves every task")
    ok, msgs = r.validate()
    check(ok, "validate() passes with a default model")


def test_per_task_overrides():
    r = ModelRouter(
        default_model="openrouter/google/gemma",
        overrides={"verify": "anthropic/claude", "classify": "ollama/llama3.2"},
    )
    check(r.model_for("classify") == "ollama/llama3.2", "classify → cheap override")
    check(r.model_for("verify") == "anthropic/claude", "verify → strong override")
    check(r.model_for("plan") == "openrouter/google/gemma",
          "plan (no override) → default fallback")
    tbl = r.routing_table()
    check(set(tbl) == set(TASKS) and len(set(tbl.values())) == 3,
          "routing_table covers all tasks with 3 distinct models")


def test_from_env():
    env = {"CYBRIENT_LLM": "ollama/llama3.2",
           "CYBRIENT_MODEL_VERIFY": "anthropic/claude-x",
           "CYBRIENT_MODEL_ANALYZE": "openai/gpt-x"}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        r = ModelRouter.from_env()
    finally:
        for k, v in old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
    check(r.default_model == "ollama/llama3.2", "from_env reads CYBRIENT_LLM default")
    check(r.model_for("verify") == "anthropic/claude-x", "from_env reads per-task override")
    check(r.model_for("plan") == "ollama/llama3.2", "unset task falls back to default")


def test_validation_errors_are_useful():
    r = ModelRouter(default_model="", overrides={})
    ok, msgs = r.validate()
    check(not ok and any("No model configured" in m for m in msgs),
          "no model configured → validation fails with a clear message")


def test_describe_and_no_secrets():
    r = ModelRouter(default_model="ollama/llama3.2",
                    overrides={"verify": "anthropic/claude"},
                    api_key="sk-SECRET-123456")
    text = r.describe()
    check("verify" in text and "anthropic/claude" in text, "describe lists task→model")
    check("default" in text, "describe marks default-fallback tasks")
    check("sk-SECRET-123456" not in text, "describe never prints the API key")


def test_provider_caching_offline():
    # LLMProvider.__init__ is offline (no network); verify routing wires it up.
    r = ModelRouter(default_model="ollama/llama3.2",
                    overrides={"verify": "ollama/other"})
    try:
        p_plan = r.provider_for("plan")
        p_plan2 = r.provider_for("plan")
        p_verify = r.provider_for("verify")
    except Exception as exc:
        check(False, f"provider_for raised offline: {exc}")
        return
    check(p_plan.model == "ollama/llama3.2", "provider_for(plan) uses the default model")
    check(p_plan is p_plan2, "providers are cached per model")
    check(p_verify.model == "ollama/other" and p_verify is not p_plan,
          "distinct task model → distinct provider instance")


if __name__ == "__main__":
    test_single_model_for_everything()
    test_per_task_overrides()
    test_from_env()
    test_validation_errors_are_useful()
    test_describe_and_no_secrets()
    test_provider_caching_offline()
    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL MODEL-ROUTER TESTS PASSED ✅")
