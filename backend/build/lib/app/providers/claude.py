from __future__ import annotations

import os
from typing import Any

from .base import ProviderError, ProviderResponse, ProviderResponseError


class ClaudeProvider:
    name = "Claude API"

    def __init__(
        self,
        model: str | None,
        api_key: str | None = None,
        client: Any = None,
        debug: bool = False,
    ) -> None:
        self.model = model or "Not configured"
        self.debug = debug
        self._api_key = api_key if api_key is not None else os.getenv("ANTHROPIC_API_KEY")
        self._client = client

    def generate(self, system_prompt: str, user_prompt: str) -> ProviderResponse:
        if not self._api_key and self._client is None:
            raise ProviderError("ANTHROPIC_API_KEY is not configured.")
        if self.model == "Not configured":
            raise ProviderError("SUSDUCK_CLAUDE_MODEL is not configured.")
        client = self._client
        if client is None:
            try:
                from anthropic import Anthropic
            except ImportError as exc:
                raise ProviderError("Claude support is not installed. Run: pip install -e .[claude]") from exc
            try:
                client = Anthropic(api_key=self._api_key)
            except Exception as exc:  # SDK validates configuration with provider-specific exceptions.
                raise ProviderError(f"Claude client could not be initialized: {exc}") from exc
        try:
            message = client.messages.create(
                model=self.model,
                max_tokens=1400,
                temperature=0,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
            text = "".join(
                block.text for block in message.content
                if getattr(block, "type", None) == "text" and isinstance(getattr(block, "text", None), str)
            )
        except Exception as exc:
            raise ProviderError(f"Claude API analysis failed: {exc}") from exc
        if not text.strip():
            raise ProviderResponseError("Claude API returned no text analysis.")
        return ProviderResponse(text=text, provider=self.name, model=self.model)
