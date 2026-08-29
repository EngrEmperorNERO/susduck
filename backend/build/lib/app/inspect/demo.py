from __future__ import annotations

import json
from importlib.resources import files

from .models import NetworkConnection, PersistenceItem, ProcessEvidence, ProcessFinding
from .redaction import redact_command_line
from .scoring import score_process


def load_demo_finding() -> ProcessFinding:
    fixture = files("app.inspect.fixtures").joinpath("demo_process.json").read_text(encoding="utf-8")
    data = json.loads(fixture)
    data["cmdline"] = redact_command_line(data.get("cmdline", []))
    data["persistence"] = [PersistenceItem(**item) for item in data.get("persistence", [])]
    data["connections"] = [NetworkConnection(**item) for item in data.get("connections", [])]
    process = ProcessEvidence(**data)
    return ProcessFinding(process, score_process(process))

