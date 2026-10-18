"""Provider adapters + capability discovery.

Different LLM providers do NOT share identical capabilities — some do native
tool/function calling, some don't; context windows vary wildly; local servers
(Ollama, LM Studio, vLLM) are reached over an OpenAI-compatible endpoint. This
module discovers a provider's capabilities from configuration + provider
metadata (never by guessing from a specific model *name*) and exposes a small
adapter that decides how to shape a request (whether to send tool schemas, how
to cap max_tokens against the context window, which base URL applies).

LiteLLM remains the transport (see llm.provider); this layer sits in front so
the planner never, e.g., sends tool schemas to a model that can't use them.

Capability flags are PROVIDER-level defaults, overridable by config/env — they
are not a hardcoded list of model names.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict


# Providers we recognise. Local OpenAI-compatible servers are detected via base URL.
OPENAI, ANTHROPIC, GEMINI, OPENROUTER, GROQ, OLLAMA, LMSTUDIO, VLLM, CUSTOM, UNKNOWN = (
    "openai", "anthropic", "gemini", "openrouter", "groq", "ollama",
    "lmstudio", "vllm", "custom", "unknown")


@dataclass
class ProviderCapabilities:
    provider: str
    model: str
    supports_tools: bool = True          # native function/tool calling
    supports_structured_output: bool = False
    supports_streaming: bool = True
    context_limit: int = 8192            # tokens
    openai_compatible: bool = False
    source: str = "known"                # known | config | default
    notes: str = ""

    def to_dict(self):
        return asdict(self)

    def redacted(self) -> str:
        return (f"{self.provider}:{self.model} — tools={self.supports_tools} "
                f"structured={self.supports_structured_output} "
                f"ctx={self.context_limit} oai_compat={self.openai_compatible} "
                f"[{self.source}]")


# Provider-level capability DEFAULTS (flags, not model names). Conservative.
_KNOWN = {
    OPENAI:     dict(supports_tools=True, supports_structured_output=True,
                     context_limit=128000, openai_compatible=True),
    ANTHROPIC:  dict(supports_tools=True, supports_structured_output=True,
                     context_limit=200000),
    GEMINI:     dict(supports_tools=True, supports_structured_output=True,
                     context_limit=1000000),
    OPENROUTER: dict(supports_tools=True, supports_structured_output=False,
                     context_limit=32000, openai_compatible=True,
                     notes="tool support varies by routed model"),
    GROQ:       dict(supports_tools=True, supports_structured_output=False,
                     context_limit=32000, openai_compatible=True),
    OLLAMA:     dict(supports_tools=True, supports_structured_output=False,
                     context_limit=8192, openai_compatible=True,
                     notes="tool support depends on the local model"),
    LMSTUDIO:   dict(supports_tools=False, supports_structured_output=False,
                     context_limit=8192, openai_compatible=True,
                     notes="many local models lack reliable tool calling"),
    VLLM:       dict(supports_tools=True, supports_structured_output=False,
                     context_limit=8192, openai_compatible=True),
    CUSTOM:     dict(supports_tools=False, supports_structured_output=False,
                     context_limit=8192, openai_compatible=True,
                     notes="unknown OpenAI-compatible endpoint — assume minimal"),
    UNKNOWN:    dict(supports_tools=True, supports_structured_output=False,
                     context_limit=8192, source="default",
                     notes="provider unrecognised — capabilities ASSUMED; "
                           "override via config if wrong"),
}


def detect_provider(model: str, api_base: str = "") -> str:
    m = (model or "").lower()
    base = (api_base or "").lower()

    # Explicit model prefixes win for cloud providers.
    if m.startswith("anthropic/") or "claude" in m:
        return ANTHROPIC
    if m.startswith("openrouter/"):
        return OPENROUTER
    if m.startswith("gemini/") or m.startswith("google/") or "gemini" in m:
        return GEMINI
    if m.startswith("groq/"):
        return GROQ
    if m.startswith("ollama/"):
        return OLLAMA
    if m.startswith("openai/") or m.startswith("gpt-") or "gpt" in m:
        return OPENAI

    # Base-URL hints for local / self-hosted OpenAI-compatible servers.
    if base:
        if "11434" in base or "ollama" in base:
            return OLLAMA
        if "lmstudio" in base or ":1234" in base:
            return LMSTUDIO
        if "vllm" in base or ":8000" in base:
            return VLLM
        if base.startswith("http"):
            return CUSTOM
    return UNKNOWN


def capabilities_for(model: str, api_base: str = "", overrides: dict = None) -> ProviderCapabilities:
    """Resolve capabilities: provider default, then explicit config overrides."""
    provider = detect_provider(model, api_base)
    base = dict(_KNOWN.get(provider, _KNOWN[UNKNOWN]))
    source = base.pop("source", "known")
    caps = ProviderCapabilities(provider=provider, model=model, source=source, **base)

    if overrides:
        applied = False
        for field in ("supports_tools", "supports_structured_output",
                      "supports_streaming", "context_limit", "openai_compatible"):
            if field in overrides and overrides[field] is not None:
                setattr(caps, field, overrides[field])
                applied = True
        if applied:
            caps.source = "config"
    return caps


class RequestAdapter:
    """Decides how to shape a request for a provider's capabilities."""

    def __init__(self, capabilities: ProviderCapabilities):
        self.caps = capabilities

    def params(self, want_tools: bool, requested_max_tokens: int) -> dict:
        """Return the adapted request knobs.

        - `send_tools`: only when the caller wants tools AND the provider
          supports them (otherwise the planner falls back to text parsing).
        - `max_tokens`: capped so the *output* can't exceed ~1/4 of the context
          window (leaving room for the prompt).
        """
        ctx_cap = max(256, self.caps.context_limit // 4)
        return {
            "send_tools": bool(want_tools and self.caps.supports_tools),
            "max_tokens": min(requested_max_tokens, ctx_cap),
            "tools_dropped": bool(want_tools and not self.caps.supports_tools),
        }
