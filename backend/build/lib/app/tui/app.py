from __future__ import annotations

import importlib.util
import os
from time import monotonic
from collections.abc import Callable
from typing import Any

from rich.markup import escape
from textual import events
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, LoadingIndicator, Static
from textual.timer import Timer
from textual.worker import Worker

from app.core.config import Settings, load_settings
from app.inspect.analyzer import analyze_finding
from app.inspect.collectors.system import collect_system
from app.inspect.models import AIResult, NetworkConnection, PersistenceItem, ProcessFinding, to_dict
from app.providers.base import ProviderError
from app.providers.factory import create_provider
from app.services.inspection import InspectionService

from .intents import Intent, parse_intent
from .mascot import DefenderDuck
from .theme import APP_CSS
from .widgets.activity import ActivityLog
from .widgets.ai_analysis import render_ai_loading, render_ai_result
from .widgets.command_input import CommandInput
from .widgets.findings import FindingsTable


class CloudConsentScreen(ModalScreen[bool]):
    """Explicit cloud privacy boundary; dismissal defaults to denial."""

    DEFAULT_CSS = """
    CloudConsentScreen { align: center middle; background: #000000 70%; }
    #cloud-dialog { width: 72; max-width: 92%; height: auto; background: #12100d; border: round #ff8a1f; padding: 1 2; }
    #cloud-title { color: #ff8a1f; text-style: bold; height: 2; }
    #cloud-actions { height: 3; align-horizontal: right; margin-top: 1; }
    #allow-cloud { background: #ff8a1f; color: #080706; margin-left: 1; }
    #deny-cloud { background: #29241e; color: #e8e5df; }
    """

    BINDINGS = [("escape", "deny", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="cloud-dialog"):
            yield Label("CLOUD AI ANALYSIS - CLAUDE API", id="cloud-title")
            yield Static(
                "Normalized endpoint evidence may be sent to Anthropic:\n"
                "- process metadata and executable path\n"
                "- redacted command line and signature status\n"
                "- deterministic indicators and network endpoint metadata\n\n"
                "Never sent: environments, file contents, browser data, credentials, raw memory, or arbitrary documents.\n\n"
                "Continue for this session?",
            )
            with Horizontal(id="cloud-actions"):
                yield Button("Keep local", id="deny-cloud")
                yield Button("Allow Claude", id="allow-cloud")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "allow-cloud")

    def action_deny(self) -> None:
        self.dismiss(False)


class SusDuckApp(App[None]):
    """Full-screen read-only interface backed by the existing SusDuck engine."""

    TITLE = "SusDuck"
    SUB_TITLE = "Read-only endpoint inspector"
    CSS = APP_CSS
    BINDINGS = [
        ("ctrl+q", "quit", "Exit"),
        ("ctrl+l", "clear_view", "Clear"),
        ("ctrl+c", "cancel_operation", "Cancel"),
        ("escape", "go_home", "Back"),
        ("pageup", "scroll_content_up", "Scroll up"),
        ("pagedown", "scroll_content_down", "Scroll down"),
        ("f2", "toggle_focus_results", "Focus results"),
    ]

    def __init__(
        self,
        service: InspectionService | None = None,
        settings: Settings | None = None,
    ) -> None:
        super().__init__()
        self.service = service or InspectionService()
        self.settings = settings or load_settings()
        self.system = collect_system()
        self.provider_name = self.settings.ai_provider if self.settings.ai_provider in {"ollama", "claude"} else "ollama"
        self.demo_mode = False
        self.cloud_allowed = self.settings.cloud_ai_accepted
        self.overview_payload: dict[str, Any] | None = None
        self.findings: list[ProcessFinding] = []
        self.selected_finding: ProcessFinding | None = None
        self.current_worker: Worker[Any] | None = None
        self.operation_token = 0
        self.scan_completed: list[str] = []
        self.active_ai_pid: int | None = None
        self.ai_started_at: float | None = None
        self.ai_timer: Timer | None = None
        self.ai_finding: ProcessFinding | None = None
        self.focus_results = False
        self.compact_layout = False
        self.compact_height = False
        self.detail_kind = ""
        self.detail_items: list[Any] = []

    def compose(self) -> ComposeResult:
        yield Static(
            "[bold #ff8a1f]SusDuck v0.1[/]  [#e8e5df]Giving weird processes the side-eye.[/]"
            "                                    [bold #ffc14d]READ ONLY MODE[/]",
            id="brand-header",
        )
        with Horizontal(id="main-grid"):
            with Vertical(id="identity-panel"):
                yield Static("SUSDUCK DEFENDER", id="identity-title")
                yield DefenderDuck()
                yield Static(id="identity-info", markup=True)
                yield Static("PROVIDERS", classes="section-label")
                yield Static(id="provider-status", markup=True)
                yield Static("SYSTEM PREVIEW", classes="section-label")
                yield Static(id="system-preview", markup=True)
            with Vertical(id="workspace-panel"):
                yield Static("LIVE ENDPOINT", id="mode-banner")
                yield Static("HOME", id="view-title")
                yield LoadingIndicator(id="busy-indicator")
                with VerticalScroll(id="content-scroll"):
                    yield Static(id="content-output", markup=True)
                yield FindingsTable()
                yield DataTable(id="detail-table", cursor_type="row", zebra_stripes=True)
                yield Static(id="selected-details", markup=True)
                yield ActivityLog()
        with Vertical(id="command-dock"):
            yield CommandInput()
            yield Static(
                "[bold #ff8a1f]/scan[/]  /processes  /network  /startup  /security  /inspect PID  /ai PID  /provider  /help",
                id="quick-bar", markup=True,
            )
        yield Static("F2 focus   PgUp/PgDn scroll   Ctrl+L clear   Ctrl+C cancel   Esc back   Ctrl+Q exit", id="key-footer")

    def on_mount(self) -> None:
        self.query_one("#busy-indicator", LoadingIndicator).display = False
        self.query_one("#detail-table", DataTable).display = False
        self.query_one("#selected-details", Static).display = False
        self.query_one(ActivityLog).refresh_entries()
        self._refresh_identity()
        self._show_home()
        self.query_one(CommandInput).focus()

    def on_resize(self, event: events.Resize) -> None:
        self.compact_layout = event.size.width < 92
        self.compact_height = event.size.height < 28
        self._apply_layout()
        self.query_one("#quick-bar").display = event.size.width >= 68
        self.query_one("#command-dock").styles.height = 4 if self.compact_height else 6
        activity = self.query_one(ActivityLog)
        activity.display = event.size.height >= 30

    def on_input_submitted(self, event: Input.Submitted) -> None:
        value = event.value
        event.input.value = ""
        self.execute_text(value)

    def execute_text(self, value: str) -> Intent:
        selected_pid = self.selected_finding.process.pid if self.selected_finding else None
        intent = parse_intent(value, selected_pid)
        self._dispatch(intent)
        return intent

    def _dispatch(self, intent: Intent) -> None:
        action = intent.action
        if action == "empty":
            return
        if action == "scan":
            self._start_scan()
        elif action == "processes":
            self._start_simple("Processes", lambda: self.service.processes(demo=self.demo_mode), self._show_processes)
        elif action == "network":
            self._start_simple("External connections", lambda: self.service.network(external_only=True, demo=self.demo_mode), self._show_network)
        elif action == "startup":
            self._start_simple("Startup persistence", lambda: self.service.startup(demo=self.demo_mode), self._show_startup)
        elif action == "security":
            self._start_simple("Security posture", lambda: self.service.security(demo=self.demo_mode), self._show_security)
        elif action == "inspect":
            self._start_inspection(int(intent.argument))
        elif action == "ai":
            if intent.argument is None:
                self._show_message("AI ANALYST", "Select a process or use [bold]/ai PID[/] first.", warning=True)
            else:
                pid = int(intent.argument)
                if self.selected_finding is not None and self.selected_finding.process.pid == pid:
                    self._request_ai(self.selected_finding)
                else:
                    self._start_inspection(pid, analyze=True)
        elif action == "provider":
            self._set_provider(str(intent.argument))
        elif action == "demo":
            self._enable_demo()
        elif action == "clear":
            self.action_clear_view()
        elif action == "help":
            self._show_help()
        elif action == "exit":
            self.exit()
        elif action == "read_only_rejection":
            self._show_message(
                "READ ONLY SAFETY BOUNDARY",
                "SusDuck is operating in [bold #ffc14d]READ ONLY mode[/].\nRemediation actions are not available.",
                warning=True,
            )
            self._activity("Blocked a remediation request")
        elif action == "invalid_pid":
            self._show_message("INVALID PID", "Use a positive numeric PID, for example [bold]/inspect 1234[/].", warning=True)
        elif action == "invalid_provider":
            self._show_message("INVALID PROVIDER", "Choose [bold]ollama[/] or [bold]claude[/].", warning=True)
        elif action in {"invalid", "unknown"}:
            self._show_message(
                "COMMAND NOT RECOGNIZED",
                "That request is outside SusDuck's allowlisted actions. Use [bold]/help[/] to see safe commands.",
                warning=True,
            )

    def _start_scan(self) -> None:
        self.scan_completed = []
        self._set_view("ENDPOINT SCAN", "[bold #ffc14d]Preparing read-only inspection...[/]", mode="static")
        token = self._begin_operation("Endpoint scan")

        def progress(state: str, stage: str) -> None:
            self.call_from_thread(self._update_scan_progress, token, state, stage)

        def task() -> None:
            try:
                result = self.service.overview(demo=self.demo_mode, progress=progress)
                self.call_from_thread(self._finish_operation, token, self._show_overview, result, None)
            except Exception as exc:
                self.call_from_thread(self._finish_operation, token, None, None, str(exc))

        self.current_worker = self.run_worker(task, thread=True, exclusive=True, group="operation")

    def _update_scan_progress(self, token: int, state: str, stage: str) -> None:
        if token != self.operation_token:
            return
        if state == "complete" and stage not in self.scan_completed:
            self.scan_completed.append(stage)
        lines = [f"[green]OK[/]  {escape(item)}" for item in self.scan_completed]
        if state == "running":
            lines.append(f"[bold #ffc14d]>>[/]  {escape(stage)}...")
        self.query_one("#content-output", Static).update("\n".join(lines))

    def _start_simple(self, label: str, function: Callable[[], Any], callback: Callable[[Any], None]) -> None:
        token = self._begin_operation(label)

        def task() -> None:
            try:
                result = function()
                self.call_from_thread(self._finish_operation, token, callback, result, None)
            except Exception as exc:
                self.call_from_thread(self._finish_operation, token, None, None, str(exc))

        self.current_worker = self.run_worker(task, thread=True, exclusive=True, group="operation")

    def _begin_operation(self, label: str) -> int:
        self._stop_ai_loading()
        self.operation_token += 1
        token = self.operation_token
        self.query_one("#busy-indicator", LoadingIndicator).display = True
        self.query_one("#view-title", Static).update(label.upper())
        self.query_one("#content-output", Static).update(f"[bold #ffc14d]{escape(label)} in progress...[/]")
        self._set_content_mode("static")
        return token

    def _finish_operation(
        self,
        token: int,
        callback: Callable[[Any], None] | None,
        result: Any,
        error: str | None,
    ) -> None:
        if token != self.operation_token:
            return
        self.current_worker = None
        self._stop_ai_loading()
        self.query_one("#busy-indicator", LoadingIndicator).display = False
        if error:
            self._show_message("COLLECTOR ERROR", escape(error), warning=True)
            self._activity("Operation completed with an error")
        elif callback:
            callback(result)

    def _show_overview(self, payload: dict[str, Any]) -> None:
        self.detail_kind = "scan"
        self.detail_items = []
        self.overview_payload = payload
        self.findings = _sort_findings(payload["findings"])
        inventory = payload["inventory"]
        self._refresh_preview(inventory, self.findings)
        counts = self._risk_counts(self.findings)
        collectors = self._collector_summary(payload)
        priority = sum(counts[name] for name in ("Critical", "High", "Medium"))
        next_action = (
            f"[bold #ff8a1f]NEXT ACTION[/]\n{priority} Critical, High, or Medium findings deserve review.\n"
            "Use Up/Down to select a visible finding and Enter to investigate."
            if priority else
            "[bold #ff8a1f]NEXT ACTION[/]\nNo Medium, High, or Critical findings were detected.\n"
            "Review Low findings if additional validation is required."
        )
        output = (
            f"[bold #ff8a1f]RISK SUMMARY — FINDING COUNTS[/]   "
            f"[bold red]Critical {counts['Critical']}[/]   [#ff8a1f]High {counts['High']}[/]   "
            f"[#ffc14d]Medium {counts['Medium']}[/]   Low {counts['Low']}   [dim]Info {counts['Informational']}[/]\n\n"
            f"[bold #ff8a1f]COLLECTOR SUMMARY[/]\n{collectors}\n"
            "[dim]OK means the collector completed successfully; it does not mean no findings were detected.[/]\n\n"
            "[dim]Broad scan uses fast inventory. /inspect PID adds signature, hash, file metadata, and ancestry.[/]\n\n"
            "[bold #ff8a1f]TOP FINDINGS[/]\n"
        )
        self._set_view("SCAN RESULTS", output, mode="findings")
        self.query_one(FindingsTable).load_findings(self.findings, scan=True)
        self._set_selected_details(next_action)
        if self.findings:
            self.query_one(FindingsTable).move_cursor(row=0)
            self._show_finding_details(self.findings[0], next_action=True)
        self._activity("Demo fixture loaded" if payload.get("demo") else "Endpoint scan completed")

    def _show_processes(self, payload: dict[str, Any]) -> None:
        self.detail_kind = "processes"
        self.detail_items = []
        self.findings = _sort_findings(payload["findings"])
        self._set_view(
            "PROCESS FINDINGS",
            f"[bold]Collector status[/]  {escape(str(payload['collector']))}\n"
            "[dim]Status describes collection success. Rows are prioritized by deterministic risk.[/]\n"
            "[dim]Fast inventory is shown. /inspect PID performs deep executable enrichment.[/]",
            mode="findings",
        )
        self.query_one(FindingsTable).load_findings(self.findings)
        if self.findings:
            self.query_one(FindingsTable).move_cursor(row=0)
            self._show_finding_details(self.findings[0])
        self._activity("Process findings displayed")

    def _show_network(self, payload: dict[str, Any]) -> None:
        rows = []
        self.detail_kind = "network"
        self.detail_items = list(payload["connections"])
        for item in self.detail_items:
            local = _endpoint(item.local_address, item.local_port)
            remote = _endpoint(item.remote_address, item.remote_port)
            risk = self._risk_for_pid(item.pid)
            rows.append((risk, str(item.pid or "-"), item.process_name, local, remote, item.status, "EXTERNAL" if item.external else "LOCAL"))
        self._set_view("NETWORK CONNECTIONS", self._collector_heading(payload, len(rows), "connections"), mode="details")
        self._load_details(("Risk", "PID", "Process", "Local", "Remote", "State", "Type"), rows)
        if self.detail_items:
            self._show_detail_item(0)
        self._activity("External connections displayed")

    def _show_startup(self, payload: dict[str, Any]) -> None:
        self.detail_kind = "startup"
        self.detail_items = list(payload["items"])
        rows = []
        for item in self.detail_items:
            correlated = self._finding_for_persistence(item)
            rows.append((correlated.risk.classification.upper() if correlated else "INFO", item.kind, item.name,
                         item.command or item.executable_path or "-", item.location,
                         str(correlated.process.pid) if correlated else "-"))
        self._set_view("STARTUP / PERSISTENCE", self._collector_heading(payload, len(rows), "items"), mode="details")
        self._load_details(("Risk", "Type", "Name", "Target", "Location", "PID"), rows)
        if self.detail_items:
            self._show_detail_item(0)
        self._activity("Startup persistence displayed")

    def _show_security(self, payload: dict[str, Any]) -> None:
        posture = to_dict(payload["security"])
        self.detail_kind = "security"
        self.detail_items = list(posture.items())
        rows = [(key.replace("_", " ").title(), _value(value), _security_risk(value)) for key, value in self.detail_items]
        intro = self._collector_heading(payload, len(rows), "implemented checks") + (
            "\n[dim]Security findings describe endpoint defensive posture. They are different from suspicious-process findings. "
            "Unavailable means a value could not be collected, not that it is disabled.[/]"
        )
        self._set_view("SECURITY POSTURE", intro, mode="details")
        self._load_details(("Control / Check", "Status", "Risk"), rows)
        if self.detail_items:
            self._show_detail_item(0)
        self._activity("Security posture displayed")

    def _start_inspection(self, pid: int, analyze: bool = False) -> None:
        def complete(result: Any) -> None:
            finding, status = result
            if finding is None:
                self._show_message("PROCESS UNAVAILABLE", escape(status.message or f"PID {pid} could not be inspected."), warning=True)
                return
            self.selected_finding = finding
            self._show_investigation(finding)
            self._activity(f"Investigated PID {finding.process.pid}")
            if analyze:
                self._request_ai(finding)

        self._start_simple(f"Inspecting PID {pid}", lambda: self.service.process(pid, demo=self.demo_mode), complete)

    def _show_investigation(self, finding: ProcessFinding) -> None:
        process = finding.process
        reasons = "\n".join(f"  {reason.points:+d}  {escape(reason.rule)}" for reason in finding.risk.reasons) or "  +0  No scored indicators"
        persistence = "\n".join(f"  {escape(item.kind)}: {escape(item.name)} - {escape(item.location)}" for item in process.persistence) or "  None found"
        connections = "\n".join(f"  {item.protocol} {_endpoint(item.remote_address, item.remote_port)} [{escape(item.status)}]" for item in process.connections) or "  None found"
        ancestry = " <- ".join(f"{escape(str(item.get('name', 'Unknown')))} ({item.get('pid', '-')})" for item in process.ancestry) or "Unavailable"
        checks = "\n".join(f"  {index}. {escape(check)}" for index, check in enumerate(finding.risk.recommended_checks, 1)) or "  None supplied"
        body = (
            f"[bold #ff8a1f]PROCESS[/]\n"
            f"[bold]Process[/]       {escape(process.name)}\n[bold]PID[/]           {process.pid}\n"
            f"[bold]Parent[/]        {escape(process.parent_name)} ({process.ppid})\n"
            f"[bold]Executable[/]    {escape(process.exe or 'Unavailable')}\n[bold]User[/]          {escape(process.username)}\n"
            f"[bold]Command line[/]  {escape(' '.join(process.cmdline) or 'Unavailable')}\n"
            f"[bold]Signature[/]     {escape(process.signature_status)} {escape(process.signer)}\n"
            f"\n[bold #ff8a1f]RISK[/]  [bold]{finding.risk.score}/100  {escape(finding.risk.classification.upper())}[/]\n"
            f"[bold]SCORE REASONS[/]\n{reasons}\n\n"
            f"[bold #ff8a1f]FILE[/]\n[bold]Executable[/]    {escape(process.exe or 'Unavailable')}\n"
            f"[bold]Command line[/]  {escape(' '.join(process.cmdline) or 'Unavailable')}\n"
            f"[bold]Signature[/]     {escape(process.signature_status)} {escape(process.signer)}\n"
            f"[bold]SHA-256[/]       {escape(process.sha256)}\n[bold]Created[/]       {escape(process.file_created or 'Unavailable')}\n\n"
            f"[bold #ff8a1f]PARENT / ANCESTRY[/]\n{ancestry}\n\n"
            f"[bold #ff8a1f]PERSISTENCE[/]\n{persistence}\n\n[bold #ff8a1f]NETWORK[/]\n{connections}\n\n"
            f"[bold #ff8a1f]RECOMMENDED READ-ONLY CHECKS[/]\n{checks}\n\n"
            f"[dim]This does not prove the process is malicious. Use /ai {process.pid} for a separate explanation.\n"
            "No remediation action was performed.[/]"
        )
        self._set_view(f"PROCESS INVESTIGATION - PID {process.pid}", body, mode="static")

    def _request_ai(self, finding: ProcessFinding) -> None:
        if self.active_ai_pid == finding.process.pid and self.current_worker is not None:
            return
        if self.provider_name == "claude" and not self._claude_ready():
            result = AIResult(
                "Claude API",
                self.settings.claude_model or "Not configured",
                "UNAVAILABLE",
                error=(
                    "CLAUDE NOT CONFIGURED\n\nAnthropic API credentials are not configured. "
                    "Use /provider ollama to return to local analysis."
                ),
            )
            self._show_ai(finding, result)
            self._activity("Claude unavailable - not configured")
            return
        if self.provider_name == "claude" and not self.cloud_allowed:
            self.push_screen(CloudConsentScreen(), lambda allowed: self._cloud_consent_finished(allowed, finding))
            return
        self._start_ai(finding)

    def _cloud_consent_finished(self, allowed: bool | None, finding: ProcessFinding) -> None:
        if not allowed:
            self._show_message("CLOUD AI NOT AUTHORIZED", "No endpoint evidence was sent. The deterministic result is unchanged.", warning=True)
            self._activity("Claude analysis declined")
            return
        self.cloud_allowed = True
        self._refresh_identity()
        self._start_ai(finding)

    def _start_ai(self, finding: ProcessFinding) -> None:
        original_score = finding.risk.score
        token = self._begin_ai_operation(finding)

        def analyze() -> AIResult:
            try:
                provider = create_provider(self.provider_name, self.settings)
                return analyze_finding(finding, provider)
            except ProviderError as exc:
                model = self.settings.claude_model if self.provider_name == "claude" else self.settings.ollama_model
                return AIResult(self.provider_name, model or "Not configured", "UNAVAILABLE", error=str(exc))

        def complete(result: AIResult) -> None:
            if finding.risk.score != original_score:
                self._show_message("SAFETY ERROR", "AI analysis was discarded because deterministic state changed.", warning=True)
                return
            self._show_ai(finding, result)
            if result.status == "OK":
                self._activity(f"AI analysis completed  {self.provider_name}")
            else:
                self._activity(f"AI analysis {result.status.lower()}  {self.provider_name}")

        def task() -> None:
            try:
                result = analyze()
                self.call_from_thread(self._finish_operation, token, complete, result, None)
            except Exception as exc:
                self.call_from_thread(self._finish_operation, token, None, None, str(exc))

        self.current_worker = self.run_worker(task, thread=True, exclusive=True, group="operation")

    def _begin_ai_operation(self, finding: ProcessFinding) -> int:
        self._stop_ai_loading()
        self.operation_token += 1
        token = self.operation_token
        self.active_ai_pid = finding.process.pid
        self.ai_finding = finding
        self.ai_started_at = monotonic()
        self.query_one("#busy-indicator", LoadingIndicator).display = True
        self._set_content_mode("static")
        self._update_ai_loading()
        self.ai_timer = self.set_interval(1.0, self._update_ai_loading)
        self._activity(f"AI analysis started  {self.provider_name}")
        return token

    def _update_ai_loading(self) -> None:
        if self.active_ai_pid is None or self.ai_finding is None or self.ai_started_at is None:
            return
        elapsed = max(0, int(monotonic() - self.ai_started_at))
        model = self.settings.claude_model if self.provider_name == "claude" else self.settings.ollama_model
        self._set_view(
            f"AI ANALYSIS - PID {self.active_ai_pid}",
            render_ai_loading(self.ai_finding, self.provider_name, model or "Not configured", elapsed),
            mode="static",
        )

    def _stop_ai_loading(self) -> None:
        if self.ai_timer is not None:
            self.ai_timer.stop()
            self.ai_timer = None
        self.active_ai_pid = None
        self.ai_started_at = None
        self.ai_finding = None

    def _show_ai(self, finding: ProcessFinding, result: AIResult) -> None:
        self._set_view(
            f"AI ANALYSIS - PID {finding.process.pid}",
            render_ai_result(finding, result),
            mode="static",
        )

    def _set_provider(self, provider: str) -> None:
        self.provider_name = provider
        self._refresh_identity()
        locality = "cloud - authorization required before use" if provider == "claude" else "local"
        self._show_message("AI PROVIDER", f"Selected [bold #ff8a1f]{escape(provider.title())}[/] ({locality}).")
        self._activity(f"Provider selected - {provider}")

    def _enable_demo(self) -> None:
        self.demo_mode = True
        banner = self.query_one("#mode-banner", Static)
        banner.update("DEMO FIXTURE — NOT LIVE ENDPOINT DATA")
        banner.add_class("demo")
        self._activity("Demo fixture enabled")
        self._start_scan()

    def _show_help(self) -> None:
        self._set_view(
            "COMMAND HELP",
            "[bold #ff8a1f]INSPECTION[/]\n"
            "/scan              Full endpoint overview\n/processes         Prioritized findings\n"
            "/network           External connections\n/startup           Persistence inventory\n"
            "/security          Windows security posture\n/inspect PID       Deep process investigation\n"
            "/ai PID            Separate AI explanation\n\n"
            "[bold #ff8a1f]SESSION[/]\n/provider ollama   Local provider\n/provider claude   Cloud provider\n"
            "/demo              Load safe fixture\n/clear             Reset home view\n/exit              Quit\n\n"
            "[dim]Natural language examples: 'show suspicious processes', 'show external connections', "
            "'investigate PID 18324', 'why is this suspicious?', 'use claude'.[/]",
            mode="static",
        )

    def _show_home(self) -> None:
        body = (
            "[bold #ff8a1f]TIPS FOR GETTING STARTED[/]\n\n"
            "[bold]/scan[/]         Inspect the endpoint\n"
            "[bold]/processes[/]    Show prioritized findings\n"
            "[bold]/network[/]      Show external connections\n"
            "[bold]/security[/]     Review security posture\n"
            "[bold]/demo[/]         Load the safe presentation fixture\n\n"
            "[dim]The home screen uses cheap identity checks only. Run /scan to collect endpoint evidence.[/]"
        )
        self._set_view("HOME", body, mode="static")

    def _show_message(self, title: str, message: str, warning: bool = False) -> None:
        color = "#ffc14d" if warning else "#ff8a1f"
        self._set_view(title, f"[bold {color}]{message}[/]", mode="static")

    def _set_view(self, title: str, content: str, mode: str) -> None:
        self.query_one("#view-title", Static).update(escape(title))
        self.query_one("#content-output", Static).update(content)
        self._set_content_mode(mode)

    def _set_content_mode(self, mode: str) -> None:
        output = self.query_one("#content-output", Static)
        scroll = self.query_one("#content-scroll", VerticalScroll)
        findings = self.query_one(FindingsTable)
        details = self.query_one("#detail-table", DataTable)
        findings.display = mode == "findings"
        details.display = mode == "details"
        selected = self.query_one("#selected-details", Static)
        selected.display = mode in {"findings", "details"} and not self.compact_height
        output.styles.height = "auto"
        scroll.styles.height = "auto" if mode in {"findings", "details"} else "1fr"
        scroll.scroll_home(animate=False)
        if mode not in {"findings", "details"}:
            selected.update("")

    def _load_details(self, columns: tuple[str, ...], rows: list[tuple[Any, ...]]) -> None:
        table = self.query_one("#detail-table", DataTable)
        table.clear(columns=True)
        table.add_columns(*columns)
        for row in rows:
            table.add_row(*(str(item) for item in row))
        table.display = True
        if rows:
            table.move_cursor(row=0)

    def _collector_heading(self, payload: dict[str, Any], observations: int, noun: str) -> str:
        return (
            f"[bold]Collector status[/]  {escape(str(payload['collector']))}    "
            f"[bold]Observations[/]  {observations} {escape(noun)}\n"
            "[dim]Collector status describes execution success, not risk.[/]"
        )

    def _collector_summary(self, payload: dict[str, Any]) -> str:
        inventory = payload["inventory"]
        process_counts = self._risk_counts(self.findings)
        process_findings = _compact_counts(process_counts)
        rows = [
            ("Processes", payload["collectors"].get("Process Collector", "Unavailable"), inventory.get("processes", 0), process_findings),
            ("Network", payload["collectors"].get("Network Collector", "Unavailable"), inventory.get("connections", 0), self._correlated_counts("network")),
            ("Startup", payload["collectors"].get("Startup Collector", "Unavailable"), inventory.get("startup_items", 0), self._correlated_counts("startup")),
            ("Security", payload["collectors"].get("Security Collector", "Unavailable"), len(to_dict(payload.get("security", {}))), "See /security"),
        ]
        header = "COLLECTOR       STATUS          OBSERVATIONS   FINDINGS"
        lines = [header]
        for name, status, observations, findings in rows:
            status_text = str(status)
            lines.append(f"{name:<15} {status_text:<15} {str(observations):<14} {findings}")
        return "\n".join(escape(line) for line in lines)

    def _correlated_counts(self, kind: str) -> str:
        matching: list[ProcessFinding] = []
        for finding in self.findings:
            evidence = finding.process.connections if kind == "network" else finding.process.persistence
            if evidence:
                matching.append(finding)
        return _compact_counts(self._risk_counts(matching)) if matching else "None"

    def _risk_for_pid(self, pid: int | None) -> str:
        finding = next((item for item in self.findings if item.process.pid == pid), None)
        return finding.risk.classification.upper() if finding else "INFO"

    def _finding_for_persistence(self, item: PersistenceItem) -> ProcessFinding | None:
        for finding in self.findings:
            for reference in finding.process.persistence:
                if (reference.kind, reference.name, reference.location) == (item.kind, item.name, item.location):
                    return finding
        return None

    def _set_selected_details(self, content: str) -> None:
        selected = self.query_one("#selected-details", Static)
        selected.update(content)
        selected.display = not self.compact_height

    def _show_finding_details(self, finding: ProcessFinding, *, next_action: bool = False) -> None:
        primary = next((reason.rule for reason in finding.risk.reasons if reason.points > 0), "No scored indicators")
        details = (
            "[bold #ff8a1f]SELECTED FINDING[/]\n"
            f"[bold]Process[/]  {escape(finding.process.name)}    [bold]PID[/]  {finding.process.pid}    "
            f"[bold]Risk[/]  {escape(finding.risk.classification.upper())} {finding.risk.score}/100\n"
            f"[bold]Executable[/]  {escape(finding.process.exe or 'Unavailable')}\n"
            f"[bold]Primary reason[/]  {escape(primary)}\n"
            f"[dim]Enter investigates PID {finding.process.pid}.[/]"
        )
        if next_action:
            counts = self._risk_counts(self.findings)
            priority = sum(counts[name] for name in ("Critical", "High", "Medium"))
            guidance = (
                f"{priority} Critical, High, or Medium findings deserve review."
                if priority else "No Medium, High, or Critical findings were detected; review Low findings if needed."
            )
            details += f"\n\n[bold #ff8a1f]NEXT ACTION[/]\n{guidance}  Use Up/Down and Enter."
        self._set_selected_details(details)

    def _show_detail_item(self, row: int) -> None:
        if not (0 <= row < len(self.detail_items)):
            return
        item = self.detail_items[row]
        if self.detail_kind == "network":
            risk = self._risk_for_pid(item.pid)
            content = (
                "[bold #ff8a1f]SELECTED CONNECTION[/]\n"
                f"[bold]Process[/]  {escape(item.process_name)}    [bold]PID[/]  {item.pid or '-'}    "
                f"[bold]Risk[/]  {risk}\n[bold]Protocol[/]  {escape(item.protocol)}    [bold]State[/]  {escape(item.status)}    "
                f"[bold]Classification[/]  {'External' if item.external else 'Local'}\n"
                f"[bold]Local[/]   {escape(_endpoint(item.local_address, item.local_port))}\n"
                f"[bold]Remote[/]  {escape(_endpoint(item.remote_address, item.remote_port))}\n"
                + (f"[dim]Enter investigates owning PID {item.pid}.[/]" if item.pid else "[dim]No owning PID is available.[/]")
            )
        elif self.detail_kind == "startup":
            correlated = self._finding_for_persistence(item)
            reason = "Correlated with an active process" if correlated else "Persistence inventory observation"
            content = (
                "[bold #ff8a1f]SELECTED STARTUP ENTRY[/]\n"
                f"[bold]Name[/]  {escape(item.name)}    [bold]Type[/]  {escape(item.kind)}    "
                f"[bold]Risk[/]  {correlated.risk.classification.upper() if correlated else 'INFO'}\n"
                f"[bold]Location[/]  {escape(item.location)}\n[bold]Target[/]  {escape(item.command or item.executable_path or 'Unavailable')}\n"
                f"[bold]Reason[/]  {reason}\n"
                + (f"[dim]Enter investigates correlated PID {correlated.process.pid}.[/]" if correlated else "[dim]No active process correlation is available.[/]")
            )
        else:
            key, value = item
            content = (
                "[bold #ff8a1f]SELECTED SECURITY CHECK[/]\n"
                f"[bold]Control[/]  {escape(key.replace('_', ' ').title())}\n"
                f"[bold]Status[/]   {escape(_value(value))}\n[bold]Risk[/]     {_security_risk(value)}\n"
                "[dim]This is defensive-posture evidence; Enter performs no action.[/]"
            )
        self._set_selected_details(content)

    def _refresh_identity(self) -> None:
        self.query_one("#identity-info", Static).update(
            f"[bold]OS[/]        {escape(self.system.os)}\n"
            f"[bold]Endpoint[/]  {escape(self.system.hostname)}\n"
            f"[bold]User[/]      {escape(self.system.user)}\n"
            f"[bold]Mode[/]      [bold #ffc14d]READ ONLY[/]"
        )
        claude_ready = self._claude_ready()
        consent = "authorized this session" if self.cloud_allowed else "consent required"
        self.query_one("#provider-status", Static).update(
            f"[bold]Selected[/]  [#ff8a1f]{escape(self.provider_name)}[/]\n"
            f"[bold]Local AI[/]  Ollama / {escape(self.settings.ollama_model)}\n"
            f"[bold]Cloud AI[/]  {'Available' if claude_ready else 'Not configured'} ({consent})"
        )

    def _claude_ready(self) -> bool:
        return bool(
            self.settings.claude_model
            and os.getenv("ANTHROPIC_API_KEY")
            and importlib.util.find_spec("anthropic") is not None
        )

    def _refresh_preview(self, inventory: dict[str, Any] | None = None, findings: list[ProcessFinding] | None = None) -> None:
        if inventory is None:
            self.query_one("#system-preview", Static).update(
                "Processes       -\nConnections     -\nStartup Items   -\nRisk Findings   -\n\n[dim]Run /scan to inspect.[/]"
            )
            return
        findings = findings or []
        risky = sum(finding.risk.score >= 25 for finding in findings)
        top = findings[0] if findings else None
        top_line = (
            f"\n[#ffc14d]Top:[/] {escape(top.process.name)} {top.risk.score}/100 {escape(top.risk.classification.upper())}"
            if top else "\n[dim]No process evidence available.[/]"
        )
        self.query_one("#system-preview", Static).update(
            f"Processes       {inventory.get('processes', '-')}\nConnections     {inventory.get('connections', '-')}\n"
            f"Startup Items   {inventory.get('startup_items', '-')}\nRisk Findings   {risky}{top_line}"
        )

    def _activity(self, message: str) -> None:
        self.query_one(ActivityLog).add(message)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "findings-table":
            try:
                pid = int(str(event.row_key.value))
            except (TypeError, ValueError):
                return
            self._start_inspection(pid)
            return
        if event.data_table.id != "detail-table":
            return
        row = event.cursor_row
        if not (0 <= row < len(self.detail_items)):
            return
        item = self.detail_items[row]
        pid: int | None = None
        if self.detail_kind == "network":
            pid = item.pid
        elif self.detail_kind == "startup":
            finding = self._finding_for_persistence(item)
            pid = finding.process.pid if finding else None
        if pid:
            self._start_inspection(pid)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        row = event.cursor_row
        if event.data_table.id == "findings-table" and 0 <= row < len(self.findings):
            finding = self.findings[row]
            self.selected_finding = finding
            self._show_finding_details(finding, next_action=self.detail_kind == "scan")
        elif event.data_table.id == "detail-table":
            self._show_detail_item(row)

    def action_clear_view(self) -> None:
        self.operation_token += 1
        if self.current_worker is not None:
            self.current_worker.cancel()
            self.current_worker = None
        self._stop_ai_loading()
        self.query_one("#busy-indicator", LoadingIndicator).display = False
        self.demo_mode = False
        self.overview_payload = None
        self.findings = []
        self.selected_finding = None
        banner = self.query_one("#mode-banner", Static)
        banner.update("LIVE ENDPOINT")
        banner.remove_class("demo")
        self._refresh_preview()
        self.query_one(ActivityLog).clear_entries()
        self._show_home()
        self.query_one(CommandInput).focus()

    def action_go_home(self) -> None:
        self._show_home()
        self.query_one(CommandInput).focus()

    def action_cancel_operation(self) -> None:
        self.operation_token += 1
        if self.current_worker is not None:
            self.current_worker.cancel()
            self.current_worker = None
            self._stop_ai_loading()
            self.query_one("#busy-indicator", LoadingIndicator).display = False
            self._show_message("OPERATION CANCELLED", "The interface stopped waiting for the read-only operation.", warning=True)
            self._activity("Operation cancelled")

    def action_scroll_content_up(self) -> None:
        self.query_one("#content-scroll", VerticalScroll).scroll_page_up()

    def action_scroll_content_down(self) -> None:
        self.query_one("#content-scroll", VerticalScroll).scroll_page_down()

    def action_toggle_focus_results(self) -> None:
        self.focus_results = not self.focus_results
        self._apply_layout()
        self._activity("Focus results enabled" if self.focus_results else "Focus results disabled")

    def _apply_layout(self) -> None:
        identity = self.query_one("#identity-panel")
        identity.display = not self.focus_results and not self.compact_layout
        self.query_one("#workspace-panel").set_class(self.focus_results, "focused-results")

    @staticmethod
    def _risk_counts(findings: list[ProcessFinding]) -> dict[str, int]:
        counts = {name: 0 for name in ["Critical", "High", "Medium", "Low", "Informational"]}
        for finding in findings:
            counts[finding.risk.classification] += 1
        return counts


def _endpoint(address: str, port: int | None) -> str:
    if not address:
        return "-"
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _bullets(values: list[str]) -> str:
    return "\n".join(f"- {escape(value)}" for value in values) or "- None supplied"


def _value(value: Any) -> str:
    return ", ".join(str(item) for item in value) if isinstance(value, list) else str(value)


def _compact_counts(counts: dict[str, int]) -> str:
    visible = [f"{count} {name}" for name, count in counts.items() if count]
    return " / ".join(visible) if visible else "None"


def _security_risk(value: Any) -> str:
    text = _value(value).strip().lower()
    if text in {"disabled", "stopped", "off", "false", "not enabled"}:
        return "WARNING"
    if "unavailable" in text or "error" in text:
        return "UNKNOWN"
    return "INFORMATIONAL"


def _sort_findings(findings: list[ProcessFinding]) -> list[ProcessFinding]:
    severity = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    return sorted(
        findings,
        key=lambda item: (
            severity.get(item.risk.classification, 5),
            -item.risk.score,
            item.process.name.lower(),
            item.process.pid,
        ),
    )
