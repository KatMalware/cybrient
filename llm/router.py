"""Task-specific model router (model-agnostic, config-driven).

Lets one model serve everything OR different models per planning task — a cheap
model for straightforward endpoint classification, a stronger reasoning model
for ambiguous evidence analysis or finding verification. It sits on top of the
existing provider (`llm.provider.LLMProvider`, which wraps LiteLLM), so any
provider LiteLLM supports works; model names are never hardcoded — they come
from configuration.

Tasks:
    classify     — endpoint purpose classification
    hypothesize  — attack hypothesis generation
    plan         — test-plan selection (the main agent planning call)
    analyze      — response / evidence analysis
    verify       — finding verification
    report       — final report generation

Configuration (env; a config dict can override):
    CYBRIENT_LLM                 default model for every task (fallback)
    CYBRIENT_MODEL_CLASSIFY      per-task override (optional)
    CYBRIENT_MODEL_HYPOTHESIZE   …
    CYBRIENT_MODEL_PLAN
    CYBRIENT_MODEL_ANALYZE
    CYBRIENT_MODEL_VERIFY
    CYBRIENT_MODEL_REPORT

A task with no override deterministically falls back to the default model (and
the router reports it — it never silently swaps providers). Secrets are never
logged; `describe()` / `routing_table()` print only model ids.
"""
from __future__ import annotations

import os

TASKS = ("classify", "hypothesize", "plan", "analyze", "verify", "report")


class ModelRouter:
    def __init__(self, default_model: str = "", overrides: dict | None = None,
                 api_key: str = "", api_base: str = ""):
        self.default_model = (default_model or "").strip()
        self.overrides = {k: v.strip() for k, v in (overrides or {}).items()
                          if k in TASKS and v and v.strip()}
        self.api_key = api_key
        self.api_base = api_base
        self._providers: dict[str, object] = {}

    # ------------------------------------------------------------------ config
    @classmethod
    def from_env(cls, default_model: str = "", api_key: str = "", api_base: str = ""):
        default = (default_model
                   or os.environ.get("CYBRIENT_LLM")
                   or os.environ.get("CYBRIENT_MODEL")
                   or "")
        overrides = {}
        for task in TASKS:
            m = os.environ.get(f"CYBRIENT_MODEL_{task.upper()}")
            if m and m.strip():
                overrides[task] = m.strip()
        return cls(default, overrides, api_key=api_key, api_base=api_base)

    def validate(self) -> tuple[bool, list[str]]:
        """Startup validation with useful diagnostics (no secrets)."""
        msgs = []
        if not self.default_model and not self.overrides:
            msgs.append("No model configured — set CYBRIENT_LLM (or a per-task "
                        "CYBRIENT_MODEL_* override).")
            return False, msgs
        for task in TASKS:
            if not self.model_for(task):
                msgs.append(f"Task '{task}' has no model and no default fallback.")
        unknown = set(self.overrides) - set(TASKS)
        for u in unknown:
            msgs.append(f"Ignoring unknown task override: {u}")
        return (not any("no model" in m or "no default" in m for m in msgs)), msgs

    # ---------------------------------------------------------------- routing
    def model_for(self, task: str) -> str:
        return self.overrides.get(task, self.default_model)

    def provider_for(self, task: str):
        """Return an LLMProvider configured for this task's model (cached)."""
        model = self.model_for(task)
        if not model:
            raise ValueError(
                f"No model for task '{task}' — set CYBRIENT_LLM or "
                f"CYBRIENT_MODEL_{task.upper()}."
            )
        if model not in self._providers:
            from llm.provider import LLMProvider
            self._providers[model] = LLMProvider(
                model=model, api_key=self.api_key, api_base=self.api_base)
        return self._providers[model]

    # -------------------------------------------------------------- diagnostics
    def routing_table(self) -> dict:
        return {task: self.model_for(task) for task in TASKS}

    def describe(self) -> str:
        table = self.routing_table()
        distinct = sorted(set(v for v in table.values() if v))
        lines = [f"Model routing ({len(distinct)} distinct model(s)):"]
        for task in TASKS:
            model = table[task] or "<unset>"
            tag = "" if task in self.overrides else "  (default)"
            lines.append(f"  {task:12s} → {model}{tag}")
        return "\n".join(lines)
