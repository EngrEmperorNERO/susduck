from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:
    ai_provider: str = "ollama"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:7b"
    ollama_timeout: float = 180.0
    claude_model: str | None = None
    cloud_ai_accepted: bool = False
    ai_debug: bool = False


def load_settings() -> Settings:
    return Settings(
        ai_provider=os.getenv("SUSDUCK_AI_PROVIDER", "ollama").strip().lower(),
        ollama_url=os.getenv("SUSDUCK_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/"),
        ollama_model=os.getenv("SUSDUCK_OLLAMA_MODEL", "qwen2.5:7b"),
        ollama_timeout=_positive_float("SUSDUCK_OLLAMA_TIMEOUT", 180.0),
        claude_model=os.getenv("SUSDUCK_CLAUDE_MODEL") or None,
        cloud_ai_accepted=os.getenv("SUSDUCK_ALLOW_CLOUD_AI", "").lower() in {"1", "true", "yes"},
        ai_debug=os.getenv("SUSDUCK_AI_DEBUG", "").lower() in {"1", "true", "yes"},
    )


def _positive_float(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError:
        return default
    return value if value > 0 else default
