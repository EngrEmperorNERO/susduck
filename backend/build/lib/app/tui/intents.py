from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Intent:
    action: str
    argument: int | str | None = None


_DESTRUCTIVE = re.compile(
    r"\b(kill|terminate|suspend|delete|remove|quarantine|block|disable|stop|modify|write|erase)\b",
    re.IGNORECASE,
)
_PID = re.compile(r"(?:pid\s*)?(\d+)$", re.IGNORECASE)


def parse_intent(raw: str, selected_pid: int | None = None) -> Intent:
    text = " ".join(raw.strip().split())
    lowered = text.lower()
    if not text:
        return Intent("empty")
    if _DESTRUCTIVE.search(lowered):
        return Intent("read_only_rejection")

    if lowered.startswith("/"):
        return _parse_slash_command(text, selected_pid)

    natural_exact = {
        "show suspicious processes": Intent("processes"),
        "show process findings": Intent("processes"),
        "show external connections": Intent("network"),
        "show network connections": Intent("network"),
        "show security posture": Intent("security"),
        "show startup items": Intent("startup"),
        "scan this endpoint": Intent("scan"),
        "scan the endpoint": Intent("scan"),
        "run a scan": Intent("scan"),
        "use claude": Intent("provider", "claude"),
        "use ollama": Intent("provider", "ollama"),
        "switch back to local ai": Intent("provider", "ollama"),
        "switch to local ai": Intent("provider", "ollama"),
        "why is this suspicious?": Intent("ai", selected_pid),
        "why is this suspicious": Intent("ai", selected_pid),
        "clear": Intent("clear"),
        "help": Intent("help"),
        "exit": Intent("exit"),
        "quit": Intent("exit"),
    }
    if lowered in natural_exact:
        return natural_exact[lowered]
    investigate = re.fullmatch(r"(?:investigate|inspect)\s+(?:process\s+)?pid\s+(\d+)", lowered)
    if investigate:
        return Intent("inspect", int(investigate.group(1)))
    analyze = re.fullmatch(r"(?:analyze|explain)\s+(?:process\s+)?pid\s+(\d+)", lowered)
    if analyze:
        return Intent("ai", int(analyze.group(1)))
    return Intent("unknown", text)


def _parse_slash_command(text: str, selected_pid: int | None) -> Intent:
    parts = text.split(maxsplit=1)
    command = parts[0].lower()
    argument = parts[1].strip() if len(parts) == 2 else ""
    direct = {
        "/scan": "scan", "/processes": "processes", "/network": "network",
        "/startup": "startup", "/security": "security", "/demo": "demo",
        "/clear": "clear", "/help": "help", "/exit": "exit",
    }
    if command in direct:
        return Intent(direct[command]) if not argument else Intent("invalid", text)
    if command in {"/inspect", "/ai"}:
        if not argument and command == "/ai" and selected_pid is not None:
            return Intent("ai", selected_pid)
        match = _PID.fullmatch(argument)
        if not match or int(match.group(1)) <= 0:
            return Intent("invalid_pid", argument or None)
        return Intent(command[1:], int(match.group(1)))
    if command == "/provider":
        provider = argument.lower()
        return Intent("provider", provider) if provider in {"ollama", "claude"} else Intent("invalid_provider", provider or None)
    return Intent("unknown", text)
