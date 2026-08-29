from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


class ProviderError(RuntimeError):
    """A safe, user-displayable provider failure."""


class ProviderResponseError(ProviderError):
    """The provider was reached but returned an unusable response envelope."""


class ProviderTimeoutError(ProviderError):
    """The provider was reached but inference exceeded the configured timeout."""


@dataclass(frozen=True, slots=True)
class ProviderResponse:
    text: str
    provider: str
    model: str


class AIProvider(Protocol):
    name: str
    model: str
    debug: bool

    def generate(self, system_prompt: str, user_prompt: str) -> ProviderResponse: ...
