import json
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path

# Try to use python-dotenv to automatically load .env
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Try to use pydantic-settings for better validation,
# fall back to dataclass if not available.
_USE_PYDANTIC = False
try:
    from pydantic_settings import BaseSettings
    from pydantic import Field
    _USE_PYDANTIC = True
except ImportError:
    pass


if _USE_PYDANTIC:

    class CybrientConfig(BaseSettings):
        """Configuration for the Cybrient pentesting agent.

        Uses pydantic-settings for automatic env var loading
        and validation.
        """

        llm_model: str = Field(
            default="gemini/gemini-2.0-flash",
            alias="CYBRIENT_LLM"
        )
        api_key: str = Field(default="", alias="LLM_API_KEY")
        api_base: str = Field(default="", alias="LLM_API_BASE")
        api_type: str = Field(default="", alias="CYBRIENT_API_TYPE")
        reasoning_effort: str = Field(
            default="high",
            alias="CYBRIENT_REASONING_EFFORT"
        )
        scan_mode: str = "standard"
        max_steps: int = 50
        max_budget: float = 20.0
        run_name: str = ""
        cookie: str = ""

        class Config:
            env_prefix = ""
            extra = "ignore"
            populate_by_name = True

        @classmethod
        def from_env(cls):
            """Load configuration from env vars + saved config."""
            # Pydantic-settings auto-reads env vars
            config = cls()

            # Also support GEMINI_API_KEY, OPENAI_API_KEY, XAI_API_KEY, GROK_API_KEY, GROQ_API_KEY, ANTHROPIC_API_KEY, OPENROUTER_API_KEY
            if not config.api_key:
                config.api_key = (
                    os.environ.get("OPENROUTER_API_KEY")
                    or os.environ.get("GEMINI_API_KEY")
                    or os.environ.get("OPENAI_API_KEY")
                    or os.environ.get("XAI_API_KEY")
                    or os.environ.get("GROK_API_KEY")
                    or os.environ.get("GROQ_API_KEY")
                    or os.environ.get("ANTHROPIC_API_KEY")
                    or ""
                )

            # If no API key is set and no CYBRIENT_LLM specified, check if Ollama default should be used
            if not os.environ.get("CYBRIENT_LLM") and not config.api_key:
                config.llm_model = "ollama/llama3.2:latest"

            return config

        @staticmethod
        def _default_path() -> Path:
            return Path.home() / ".cybrient" / "config.json"

        @staticmethod
        def _load_json(path: Path) -> dict:
            with open(path) as f:
                return json.load(f)

        def save(self, path: str = None):
            """Save configuration to JSON file."""
            config_path = Path(path or self._default_path())
            config_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "llm_model": self.llm_model,
                "api_key": self.api_key,
                "api_base": self.api_base,
                "api_type": self.api_type,
                "reasoning_effort": self.reasoning_effort,
                "scan_mode": self.scan_mode,
                "max_steps": self.max_steps,
                "max_budget": self.max_budget,
            }
            with open(config_path, "w") as f:
                json.dump(data, f, indent=2)

        @classmethod
        def load(cls, path: str = None):
            """Load configuration from JSON file."""
            config_path = Path(path or cls._default_path())
            if not config_path.exists():
                return cls()
            try:
                data = cls._load_json(config_path)
                return cls(**{k: v for k, v in data.items()})
            except Exception:
                return cls()


else:
    # Fallback: pure dataclass implementation
    @dataclass
    class CybrientConfig:
        """Configuration for the Cybrient pentesting agent."""

        llm_model: str = "gemini/gemini-2.0-flash"
        api_key: str = ""
        api_base: str = ""
        api_type: str = ""
        reasoning_effort: str = "high"
        scan_mode: str = "standard"
        max_steps: int = 50
        max_budget: float = 20.0
        run_name: str = ""
        cookie: str = ""

        # =========================================================
        # LOAD FROM ENVIRONMENT
        # =========================================================

        @classmethod
        def from_env(cls):
            """Load configuration from environment variables."""

            config = cls()

            llm = os.environ.get("CYBRIENT_LLM")
            if llm:
                config.llm_model = llm

            # Support multiple API key env vars
            api_key = (
                os.environ.get("LLM_API_KEY")
                or os.environ.get("GEMINI_API_KEY")
                or os.environ.get("OPENAI_API_KEY")
                or os.environ.get("XAI_API_KEY")
                or os.environ.get("GROK_API_KEY")
                or os.environ.get("GROQ_API_KEY")
                or os.environ.get("ANTHROPIC_API_KEY")
                or ""
            )
            if api_key:
                config.api_key = api_key

            api_base = os.environ.get("LLM_API_BASE")
            if api_base:
                config.api_base = api_base

            api_type = os.environ.get("CYBRIENT_API_TYPE")
            if api_type:
                config.api_type = api_type

            effort = os.environ.get(
                "CYBRIENT_REASONING_EFFORT"
            )
            if effort:
                config.reasoning_effort = effort

            # If no API key set and no explicit env var, default to local Ollama
            if not llm and not api_key:
                config.llm_model = "ollama/llama3.2:latest"

            return config

        # =========================================================
        # PERSISTENCE
        # =========================================================

        @staticmethod
        def _default_path() -> Path:
            return (
                Path.home() / ".cybrient" / "config.json"
            )

        def save(self, path: str = None):
            """Save configuration to JSON file."""

            config_path = Path(
                path or self._default_path()
            )

            config_path.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            with open(config_path, "w") as f:
                json.dump(
                    asdict(self),
                    f,
                    indent=2
                )

        @classmethod
        def load(cls, path: str = None):
            """Load configuration from JSON file."""

            config_path = Path(
                path or cls._default_path()
            )

            if not config_path.exists():
                return cls()

            with open(config_path) as f:
                data = json.load(f)

            return cls(**{
                k: v
                for k, v in data.items()
                if k in cls.__dataclass_fields__
            })
