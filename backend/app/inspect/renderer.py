from __future__ import annotations

import json
import sys
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .models import AIResult, ProcessFinding, to_dict

console = Console(highlight=False)


def render_json(payload: Any) -> None:
    sys.stdout.write(json.dumps(to_dict(payload), indent=2, ensure_ascii=False, sort_keys=True) + "\n")


def render_overview(payload: dict[str, Any]) -> None:
    _header("SUSDUCK ENDPOINT INSPECTOR", payload.get("demo", False))
    system = to_dict(payload["system"])
    security = to_dict(payload["security"])
    inventory = payload["inventory"]
    _key_values("System", [("OS", system.get("os")), ("Hostname", system.get("hostname")), ("User", system.get("user")), ("Administrator", system.get("administrator"))])
    _key_values("Security", [("Defender", security.get("defender_service")), ("Real-time Protection", security.get("real_time_protection")), ("Firewall", _firewall_summary(security))])
    _key_values("Inventory", [("Processes", inventory["processes"]), ("Services", inventory["services"]), ("Startup Items", inventory["startup_items"]), ("Connections", inventory["connections"]), ("Listening Ports", inventory["listeners"])])
    findings: list[ProcessFinding] = payload["findings"]
    counts = {band: 0 for band in ["Critical", "High", "Medium", "Low", "Informational"]}
    for finding in findings:
        counts[finding.risk.classification] += 1
    _key_values("Risk Summary", list(counts.items()))
    render_findings(findings[:10], title="Top Findings")
    _key_values("Collector Status", list(payload["collectors"].items()))
    console.print("[dim]Scores identify items to investigate; they do not confirm malware. No remediation action was performed.[/dim]")


def render_processes(payload: dict[str, Any]) -> None:
    _header("SUSDUCK PROCESS INVENTORY", payload.get("demo", False))
    render_findings(payload["findings"], title=f"Prioritized Processes - {payload['collector']}")
    console.print("[dim]Heuristic findings require human review. No remediation action was performed.[/dim]")


def render_findings(findings: list[ProcessFinding], title: str) -> None:
    table = Table(title=title, box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("Risk", width=14)
    table.add_column("Score", justify="right", width=7)
    table.add_column("Process")
    table.add_column("PID", justify="right")
    table.add_column("Top indicators")
    for finding in findings:
        reasons = ", ".join(reason.rule for reason in finding.risk.reasons if reason.points > 0) or "No scored indicators"
        table.add_row(
            _risk_text(finding.risk.classification), str(finding.risk.score),
            finding.process.name, str(finding.process.pid), reasons,
        )
    if not findings:
        table.add_row("-", "-", "No process evidence available", "-", "-")
    console.print(table)


def render_network(payload: dict[str, Any], external_only: bool = False) -> None:
    _header("SUSDUCK NETWORK INVENTORY", payload.get("demo", False))
    table = Table(title=f"{'External ' if external_only else ''}Connections - {payload['collector']}", box=box.SIMPLE_HEAVY, expand=True)
    for column in ["Process / PID", "Protocol", "Local", "Remote", "Status", "External"]:
        table.add_column(column)
    for item in payload["connections"]:
        table.add_row(
            f"{item.process_name} / {item.pid if item.pid is not None else '-'}", item.protocol,
            _endpoint(item.local_address, item.local_port), _endpoint(item.remote_address, item.remote_port),
            item.status, "Yes" if item.external else "No",
        )
    console.print(table)
    console.print("[dim]Metadata only; SusDuck does not capture packets or credentials.[/dim]")


def render_startup(payload: dict[str, Any]) -> None:
    _header("SUSDUCK STARTUP / PERSISTENCE INVENTORY", payload.get("demo", False))
    table = Table(title=f"Read-only inventory - {payload['collector']}", box=box.SIMPLE_HEAVY, expand=True)
    for column in ["Type", "Name", "Location", "Status / Start type", "Command"]:
        table.add_column(column)
    for item in payload["items"]:
        table.add_row(item.kind, item.name, item.location, f"{item.status} / {item.start_type}", item.command)
    console.print(table)


def render_security(payload: dict[str, Any]) -> None:
    _header("SUSDUCK WINDOWS SECURITY POSTURE", payload.get("demo", False))
    data = to_dict(payload["security"])
    rows = [(key.replace("_", " ").title(), ", ".join(value) if isinstance(value, list) else value) for key, value in data.items()]
    _key_values(f"Read-only status - {payload['collector']}", rows)
    console.print("[dim]Unavailable does not mean disabled; it means the value could not be collected.[/dim]")


def render_process(finding: ProcessFinding, demo: bool = False) -> None:
    _header("SUSDUCK PROCESS INVESTIGATION", demo)
    process = finding.process
    rows = [
        ("PID", process.pid), ("Name", process.name), ("Executable", process.exe or "Unavailable"),
        ("User", process.username), ("Parent", f"{process.parent_name} (PID {process.ppid})"),
        ("Ancestry", " <- ".join(f"{item['name']} ({item['pid']})" for item in process.ancestry) or "Unavailable"),
        ("Command line", " ".join(process.cmdline) or "Unavailable"),
        ("SHA-256", process.sha256), ("Signature", f"{process.signature_status} {process.signer}".strip()),
        ("File created", process.file_created or "Unavailable"), ("File modified", process.file_modified or "Unavailable"),
    ]
    _key_values("Normalized evidence", rows)
    _key_values("Risk", [("Score", f"{finding.risk.score} / 100"), ("Classification", _risk_text(finding.risk.classification))])
    reason_table = Table(title="Exact score reasons", box=box.SIMPLE_HEAVY, expand=True)
    reason_table.add_column("Points", justify="right")
    reason_table.add_column("Rule")
    for reason in finding.risk.reasons:
        reason_table.add_row(f"{reason.points:+d}", reason.rule)
    if not finding.risk.reasons:
        reason_table.add_row("+0", "No scored indicators")
    console.print(reason_table)
    _key_values("Persistence references", [(item.kind, f"{item.name}: {item.location}") for item in process.persistence] or [("None found", "No collected reference matched this executable")])
    _key_values("Network connections", [(item.protocol, f"{_endpoint(item.remote_address, item.remote_port)} [{item.status}]") for item in process.connections] or [("None found", "No collected connection matched this PID")])
    console.print(Panel("\n".join(f"{index}. {check}" for index, check in enumerate(finding.risk.recommended_checks, 1)), title="Recommended read-only checks"))
    console.print("[bold]This does not prove the process is malicious.[/bold]\n[dim]No remediation action was performed.[/dim]")


def render_ai(result: AIResult) -> None:
    locality = "CLOUD" if result.provider == "Claude API" else "LOCAL"
    _header(f"{locality} AI INVESTIGATION", False)
    _key_values("Provider", [("Provider", result.provider), ("Model", result.model), ("Status", result.status)])
    if result.analysis is None:
        console.print(Panel(Text(result.error or "AI analysis unavailable."), title="AI analysis error", border_style="yellow"))
        console.print("[dim]Deterministic investigation completed successfully. No provider fallback occurred.[/dim]")
        return
    analysis = result.analysis
    console.print(Panel(analysis.assessment, title="Assessment"))
    _bullet_panel("Why it matters", analysis.why_it_matters)
    _bullet_panel("Possible benign explanations", analysis.benign_possibilities)
    _bullet_panel("Missing evidence", analysis.missing_evidence)
    _bullet_panel("Recommended read-only checks", analysis.recommended_checks)
    _key_values("Assessment metadata", [("Confidence", f"{analysis.confidence:.2f}"), ("Human review required", "Yes" if analysis.requires_human_review else "No")])
    console.print("[dim]The provider did not alter the deterministic score. No remediation action was performed.[/dim]")


def render_error(message: str) -> None:
    console.print(Panel(message, title="SusDuck could not complete this request", border_style="yellow"))


def disclose_cloud() -> None:
    Console(stderr=True, highlight=False).print(Panel(
        "Provider: Claude API\n\n"
        "May be sent: normalized process metadata, executable path, redacted command line, signature status, "
        "deterministic risk indicators, and network endpoint metadata.\n\n"
        "Not sent: environment variables, file contents, browser data, credentials, arbitrary documents, or raw memory.",
        title="CLOUD AI ANALYSIS", border_style="yellow",
    ))


def _header(title: str, demo: bool) -> None:
    if demo:
        console.print(Panel("DEMO FIXTURE - NOT LIVE ENDPOINT DATA", border_style="yellow"))
    console.rule(f"[bold cyan]{title}[/bold cyan]")


def _key_values(title: str, rows: list[tuple[str, Any]]) -> None:
    table = Table(title=title, box=box.SIMPLE, show_header=False, expand=True)
    table.add_column(style="bold", width=25)
    table.add_column()
    for key, value in rows:
        table.add_row(str(key), str(value if value not in (None, "") else "Unavailable"))
    console.print(table)


def _bullet_panel(title: str, values: list[str]) -> None:
    console.print(Panel("\n".join(f"- {value}" for value in values) or "None supplied", title=title))


def _risk_text(classification: str) -> Text:
    colors = {"Critical": "bold red", "High": "red", "Medium": "yellow", "Low": "blue", "Informational": "green"}
    return Text(classification.upper(), style=colors.get(classification, "white"))


def _endpoint(address: str, port: int | None) -> str:
    if not address:
        return "-"
    separator = "]:" if ":" in address else ":"
    prefix = "[" if ":" in address else ""
    return f"{prefix}{address}{separator}{port}" if port is not None else address


def _firewall_summary(security: dict[str, Any]) -> str:
    return ", ".join(f"{name}: {security.get(f'firewall_{name.lower()}', 'Unavailable')}" for name in ["Domain", "Private", "Public"])
