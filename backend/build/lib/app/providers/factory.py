from __future__ import annotations

from app.core.config import Settings

from .base import AIProvider, ProviderError
from .claude import ClaudeProvider
from .ollama import OllamaProvider


def create_provider(name: str, settings: Settings) -> AIProvider:
    normalized = name.strip().lower()
    if normalized == "ollama":
        return OllamaProvider(
            settings.ollama_url,
            settings.ollama_model,
            timeout=settings.ollama_timeout,
            debug=settings.ai_debug,
        )
    if normalized == "claude":
        return ClaudeProvider(settings.claude_model, debug=settings.ai_debug)
    raise ProviderError(f"Unknown AI provider '{name}'. Choose ollama or claude.")
