"""LLM configuration loader — environment variables + optional JSON file.

Precedence (low → high): built-in defaults → JSON config file
(`CYBRIENT_LLM_CONFIG`) → environment variables. Secrets are read but never
logged (see `redacted_summary`). `validate()` gives useful startup diagnostics.

Recognised keys (JSON file and/or env):
    model             CYBRIENT_LLM
    api_base          CYBRIENT_API_BASE
    api_key           CYBRIENT_API_KEY        (never logged)
    timeout           CYBRIENT_LLM_TIMEOUT    (seconds)
    retries           CYBRIENT_LLM_RETRIES
    temperature       CYBRIENT_LLM_TEMPERATURE
    context_limit     CYBRIENT_CTX_LIMIT      (capability override)
    supports_tools    CYBRIENT_SUPPORTS_TOOLS (0/1 — capability override)
"""
from __future__ import annotations

import json
import os


_DEFAULTS = {
    "model": "",
    "api_base": "",
    "api_key": "",
    "timeout": 90.0,
    "retries": 3,
    "temperature": 0.1,
    "context_limit": None,     # None → use provider default
    "supports_tools": None,    # None → use provider default
}


def _as_bool(v):
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def load_llm_config(path: str = None) -> dict:
    cfg = dict(_DEFAULTS)

    # 1) JSON file.
    path = path or os.environ.get("CYBRIENT_LLM_CONFIG")
    if path and os.path.isfile(path):
        try:
            with open(path, "r") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in cfg:
                    if k in data and data[k] is not None:
                        cfg[k] = data[k]
        except Exception as exc:
            cfg["_file_error"] = f"{path}: {exc}"

    # 2) Environment overrides.
    env_map = {
        "model": "CYBRIENT_LLM", "api_base": "CYBRIENT_API_BASE",
        "api_key": "CYBRIENT_API_KEY", "timeout": "CYBRIENT_LLM_TIMEOUT",
        "retries": "CYBRIENT_LLM_RETRIES", "temperature": "CYBRIENT_LLM_TEMPERATURE",
        "context_limit": "CYBRIENT_CTX_LIMIT",
    }
    for key, env in env_map.items():
        val = os.environ.get(env)
        if val is not None and val != "":
            cfg[key] = val
    st = os.environ.get("CYBRIENT_SUPPORTS_TOOLS")
    if st is not None and st != "":
        cfg["supports_tools"] = _as_bool(st)

    # Coerce numeric types.
    for key, caster in (("timeout", float), ("retries", int),
                        ("temperature", float), ("context_limit", int)):
        if cfg.get(key) not in (None, ""):
            try:
                cfg[key] = caster(cfg[key])
            except (TypeError, ValueError):
                cfg[f"_{key}_error"] = f"invalid {key}={cfg[key]!r}"
                cfg[key] = _DEFAULTS[key]
    return cfg


def capability_overrides(cfg: dict) -> dict:
    return {"context_limit": cfg.get("context_limit"),
            "supports_tools": cfg.get("supports_tools")}


def validate(cfg: dict) -> tuple[bool, list[str]]:
    msgs, ok = [], True
    if not cfg.get("model"):
        msgs.append("No model configured (set CYBRIENT_LLM or 'model' in the "
                    "config file).")
        ok = False
    for k in list(cfg):
        if k.startswith("_") and k.endswith("_error"):
            msgs.append(cfg[k]); ok = False
    if cfg.get("timeout", 1) <= 0:
        msgs.append("timeout must be > 0"); ok = False
    if cfg.get("retries", 0) < 0:
        msgs.append("retries must be >= 0"); ok = False
    return ok, msgs


def redacted_summary(cfg: dict) -> str:
    """One-line config summary with the API key masked."""
    key = cfg.get("api_key") or ""
    masked = (f"…{key[-4:]}" if len(key) > 8 else ("set" if key else "none"))
    return (f"model={cfg.get('model') or '<unset>'} "
            f"api_base={cfg.get('api_base') or 'default'} "
            f"api_key={masked} timeout={cfg.get('timeout')} "
            f"retries={cfg.get('retries')} temp={cfg.get('temperature')}")
