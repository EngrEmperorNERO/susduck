from __future__ import annotations

import re
from typing import Any

MASK = "********"
_OPTION = re.compile(r"(?i)^(--?(?:password|passwd|token|api-key|apikey|secret))(?:=(.*))?$")
_INLINE = re.compile(
    r"(?i)(--?(?:password|passwd|token|api-key|apikey|secret))(\s+|=)([^\s]+)"
)
_AUTH = re.compile(r"(?i)(Authorization\s*:\s*(?:Bearer\s+)?)([^\s]+)")
_BEARER = re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9._~+\-/=]+)")


def redact_command_line(arguments: list[str]) -> list[str]:
    redacted: list[str] = []
    hide_next = False
    for argument in arguments:
        if hide_next:
            redacted.append(MASK)
            hide_next = False
            continue
        match = _OPTION.match(argument)
        if match:
            if match.group(2) is not None:
                redacted.append(f"{match.group(1)}={MASK}")
            else:
                redacted.append(match.group(1))
                hide_next = True
            continue
        redacted.append(redact_text(argument))
    return redacted


def redact_text(value: str) -> str:
    value = _INLINE.sub(lambda match: f"{match.group(1)}{match.group(2)}{MASK}", value)
    value = _AUTH.sub(lambda match: f"{match.group(1)}{MASK}", value)
    return _BEARER.sub(lambda match: f"{match.group(1)}{MASK}", value)


def redact_evidence(value: Any) -> Any:
    """Recursively redact strings and omit prohibited environment-shaped fields."""
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            if key.lower() in {"environment", "env", "environ", "file_contents", "browser_data"}:
                continue
            clean[key] = redact_evidence(item)
        return clean
    if isinstance(value, list):
        return [redact_evidence(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value

