from __future__ import annotations

import json
import threading
import unittest
from copy import deepcopy
from unittest.mock import patch

from textual.containers import VerticalScroll
from textual.widgets import DataTable, Static

from app.core.config import Settings
from app.inspect.demo import load_demo_finding
from app.inspect.models import AIAnalysis, AIResult, CollectorResult
from app.providers.base import ProviderResponse
from app.tui.app import CloudConsentScreen, SusDuckApp, _sort_findings
from app.tui.intents import Intent, parse_intent
from app.tui.widgets.findings import FindingsTable


class IntentRouterTests(unittest.TestCase):
    def test_slash_commands(self) -> None:
        expected = {
            "/scan": Intent("scan"), "/processes": Intent("processes"),
            "/network": Intent("network"), "/startup": Intent("startup"),
            "/security": Intent("security"), "/demo": Intent("demo"),
            "/inspect 1234": Intent("inspect", 1234), "/ai 1234": Intent("ai", 1234),
            "/provider ollama": Intent("provider", "ollama"),
            "/provider claude": Intent("provider", "claude"),
        }
        for text, intent in expected.items():
            with self.subTest(text=text):
                self.assertEqual(parse_intent(text), intent)

    def test_natural_language_routes_only_to_allowlisted_actions(self) -> None:
        expected = {
            "show suspicious processes": Intent("processes"),
            "show external connections": Intent("network"),
            "investigate PID 18324": Intent("inspect", 18324),
            "why is this suspicious?": Intent("ai", 18324),
            "use claude": Intent("provider", "claude"),
            "switch back to local AI": Intent("provider", "ollama"),
        }
        for text, intent in expected.items():
            with self.subTest(text=text):
                self.assertEqual(parse_intent(text, selected_pid=18324), intent)

    def test_invalid_pid_provider_and_command(self) -> None:
        self.assertEqual(parse_intent("/inspect nope").action, "invalid_pid")
        self.assertEqual(parse_intent("/inspect -3").action, "invalid_pid")
        self.assertEqual(parse_intent("/provider magic").action, "invalid_provider")
        self.assertEqual(parse_intent("do an unrelated thing").action, "unknown")

    def test_destructive_language_is_rejected_before_routing(self) -> None:
        for command in ["kill PID 1234", "delete the executable", "quarantine it", "block 8.8.8.8"]:
            with self.subTest(command=command):
                self.assertEqual(parse_intent(command).action, "read_only_rejection")


class FakeInspectionService:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.finding = load_demo_finding()

    def overview(self, demo: bool = False, progress=None):
        self.calls.append("scan")
        if progress:
            progress("running", "Collecting processes")
            progress("complete", "Collecting processes")
            progress("running", "Applying deterministic rules")
            progress("complete", "Applying deterministic rules")
        return {
            "demo": demo,
            "system": {"os": "Windows 11", "hostname": "TEST-PC", "user": "tester", "administrator": "No"},
            "security": {"defender_service": "Running"},
            "inventory": {"processes": 1, "services": 0, "startup_items": 1, "connections": 1, "listeners": 0},
            "findings": [self.finding],
            "collectors": {"Process Collector": "OK", "Network Collector": "OK"},
        }

    def processes(self, demo: bool = False):
        self.calls.append("processes")
        return {"demo": demo, "findings": [self.finding], "collector": "OK"}

    def network(self, external_only: bool = False, demo: bool = False):
        self.calls.append("network")
        return {"demo": demo, "connections": self.finding.process.connections, "collector": "OK"}

    def startup(self, demo: bool = False):
        self.calls.append("startup")
        return {"demo": demo, "items": self.finding.process.persistence, "collector": "OK"}

    def security(self, demo: bool = False):
        self.calls.append("security")
        return {"demo": demo, "security": {"defender_service": "Running", "real_time_protection": "Enabled"}, "collector": "OK"}

    def process(self, pid: int | None, demo: bool = False):
        self.calls.append(f"inspect:{pid}")
        if pid != 18324 and not demo:
            return None, CollectorResult("UNAVAILABLE", f"Process {pid} no longer exists.")
        return self.finding, CollectorResult("DEMO" if demo else "OK")


class RecordingProvider:
    name = "Ollama"
    model = "test-model"

    def __init__(self) -> None:
        self.calls = 0

    def generate(self, _system: str, _user: str) -> ProviderResponse:
        self.calls += 1
        return ProviderResponse(json.dumps({
            "assessment": "Review the overlapping indicators.",
            "why_it_matters": ["Several independent signals overlap."],
            "benign_possibilities": ["It may be a legitimate updater."],
            "missing_evidence": ["Publisher provenance."],
            "recommended_checks": ["Verify the publisher."],
            "confidence": 0.75,
            "requires_human_review": True,
        }), self.name, self.model)


class BlockingProvider(RecordingProvider):
    def __init__(self) -> None:
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()

    def generate(self, system: str, user: str) -> ProviderResponse:
        self.started.set()
        self.release.wait(timeout=3)
        return super().generate(system, user)


class TUIWorkflowTests(unittest.IsolatedAsyncioTestCase):
    def make_app(self, provider: str = "ollama") -> tuple[SusDuckApp, FakeInspectionService]:
        service = FakeInspectionService()
        settings = Settings(ai_provider=provider, ollama_model="test-model", claude_model="test-claude-model")
        return SusDuckApp(service=service, settings=settings), service

    async def test_scan_processes_network_security_and_demo(self) -> None:
        app, service = self.make_app()
        async with app.run_test(size=(120, 40)) as pilot:
            app.execute_text("/scan")
            await pilot.pause(0.1)
            self.assertIn("scan", service.calls)
            self.assertEqual(app.query_one(FindingsTable).row_count, 1)
            self.assertEqual(app.scan_completed, ["Collecting processes", "Applying deterministic rules"])

            app.query_one(FindingsTable).focus()
            await pilot.press("enter")
            await pilot.pause(0.1)
            self.assertEqual(app.selected_finding.process.pid, 18324)

            for command, call in [("/processes", "processes"), ("/network", "network"), ("/security", "security")]:
                app.execute_text(command)
                await pilot.pause(0.1)
                self.assertIn(call, service.calls)

            app.execute_text("/demo")
            await pilot.pause(0.1)
            self.assertTrue(app.demo_mode)
            self.assertIn("DEMO FIXTURE", str(app.query_one("#mode-banner", Static).render()))
            self.assertTrue(app.query_one("#mascot").display)

    async def test_scan_dashboard_counts_collectors_top_findings_and_selection(self) -> None:
        app, service = self.make_app()
        service.finding.risk.classification = "Medium"
        service.finding.risk.score = 42
        async with app.run_test(size=(140, 42)) as pilot:
            app.execute_text("/scan")
            await pilot.pause(0.15)
            output = str(app.query_one("#content-output", Static).render())
            self.assertIn("RISK SUMMARY — FINDING COUNTS", output)
            self.assertIn("Medium 1", output)
            self.assertIn("COLLECTOR SUMMARY", output)
            self.assertIn("OBSERVATIONS", output)
            self.assertIn("OK means the collector completed successfully", output)
            table = app.query_one(FindingsTable)
            row = [str(cell) for cell in table.get_row_at(0)]
            self.assertEqual(row[0], "MEDIUM")
            self.assertEqual(row[1], "Process")
            self.assertIn("unsigned executable", row[-1])
            self.assertIn("NEXT ACTION", str(app.query_one("#selected-details", Static).render()))
            table.focus()
            await pilot.press("enter")
            await pilot.pause(0.1)
            self.assertIn("inspect:18324", service.calls)

    def test_findings_have_stable_severity_order(self) -> None:
        base = load_demo_finding()
        samples = []
        for pid, name, classification, score in (
            (4, "info.exe", "Informational", 0),
            (3, "medium-b.exe", "Medium", 40),
            (2, "critical.exe", "Critical", 90),
            (1, "medium-a.exe", "Medium", 40),
        ):
            finding = deepcopy(base)
            finding.process.pid = pid
            finding.process.name = name
            finding.risk.classification = classification
            finding.risk.score = score
            samples.append(finding)
        ordered = _sort_findings(samples)
        self.assertEqual([item.process.name for item in ordered], ["critical.exe", "medium-a.exe", "medium-b.exe", "info.exe"])

    async def test_process_network_startup_and_security_tables_expose_full_details(self) -> None:
        app, service = self.make_app()
        long_path = service.finding.process.exe
        async with app.run_test(size=(150, 44)) as pilot:
            app.execute_text("/processes")
            await pilot.pause(0.1)
            process_table = app.query_one(FindingsTable)
            headers = " ".join(str(column.label) for column in process_table.columns.values())
            self.assertIn("Path", headers)
            self.assertIn("Parent", headers)
            self.assertIn(long_path, str(app.query_one("#selected-details", Static).render()))

            app.execute_text("/network")
            await pilot.pause(0.1)
            table = app.query_one("#detail-table", DataTable)
            headers = " ".join(str(column.label) for column in table.columns.values())
            for name in ("PID", "Process", "Local", "Remote", "State"):
                self.assertIn(name, headers)
            network_details = str(app.query_one("#selected-details", Static).render())
            self.assertIn("SELECTED CONNECTION", network_details)
            self.assertIn("203.0.113.10:443", network_details)
            table.focus()
            await pilot.press("enter")
            await pilot.pause(0.1)
            self.assertIn("inspect:18324", service.calls)

            app.execute_text("/startup")
            await pilot.pause(0.1)
            startup_details = str(app.query_one("#selected-details", Static).render())
            self.assertIn("SELECTED STARTUP ENTRY", startup_details)
            self.assertIn("CurrentVersion\\Run", startup_details)

            app.execute_text("/security")
            await pilot.pause(0.1)
            security = str(app.query_one("#content-output", Static).render())
            self.assertIn("defensive posture", security)
            self.assertIn("execution success, not risk", security)
            self.assertIn("SELECTED SECURITY CHECK", str(app.query_one("#selected-details", Static).render()))

    async def test_focus_results_toggle_and_responsive_live_demo_identity(self) -> None:
        app, _service = self.make_app()
        async with app.run_test(size=(140, 40)) as pilot:
            await pilot.pause()
            identity = app.query_one("#identity-panel")
            self.assertTrue(identity.display)
            self.assertIn("LIVE ENDPOINT", str(app.query_one("#mode-banner", Static).render()))
            await pilot.press("f2")
            await pilot.pause()
            self.assertTrue(app.focus_results)
            self.assertFalse(identity.display)
            self.assertTrue(app.query_one("#command-dock").display)
            await pilot.press("f2")
            await pilot.pause()
            self.assertFalse(app.focus_results)
            self.assertTrue(identity.display)
            app.execute_text("/demo")
            await pilot.pause(0.1)
            self.assertIn("NOT LIVE ENDPOINT DATA", str(app.query_one("#mode-banner", Static).render()))

    async def test_small_terminal_prioritizes_table_and_non_pid_rows_stay_read_only(self) -> None:
        app, service = self.make_app()
        service.finding.process.connections[0].pid = None
        async with app.run_test(size=(80, 24)) as pilot:
            app._show_network(service.network())
            await pilot.pause()
            table = app.query_one("#detail-table", DataTable)
            self.assertTrue(table.display)
            self.assertGreater(table.size.height, 2)
            self.assertFalse(app.query_one("#selected-details", Static).display)
            prior_calls = list(service.calls)
            table.focus()
            await pilot.press("enter")
            await pilot.pause()
            self.assertEqual(service.calls, prior_calls)
            self.assertTrue(app.query_one("#command-dock").display)

    async def test_inspection_context_invalid_input_and_read_only_rejection(self) -> None:
        app, _service = self.make_app()
        async with app.run_test(size=(110, 36)) as pilot:
            app.execute_text("/inspect 18324")
            await pilot.pause(0.1)
            self.assertEqual(app.selected_finding.process.pid, 18324)

            app.execute_text("/inspect invalid")
            self.assertIn("INVALID PID", str(app.query_one("#view-title", Static).render()))
            app.execute_text("kill PID 18324")
            self.assertIn("READ ONLY", str(app.query_one("#view-title", Static).render()))
            app.execute_text("something unsupported")
            self.assertIn("COMMAND NOT RECOGNIZED", str(app.query_one("#view-title", Static).render()))

    async def test_provider_switch_and_score_unchanged_after_ai(self) -> None:
        app, service = self.make_app()
        provider = RecordingProvider()
        original_score = service.finding.risk.score
        with patch("app.tui.app.create_provider", return_value=provider):
            async with app.run_test(size=(110, 36)) as pilot:
                app.execute_text("use ollama")
                self.assertEqual(app.provider_name, "ollama")
                app.execute_text("/ai 18324")
                await pilot.pause(0.2)
                self.assertEqual(provider.calls, 1)
                self.assertEqual(service.finding.risk.score, original_score)
                self.assertIn("AI ANALYSIS", str(app.query_one("#view-title", Static).render()))
                rendered = str(app.query_one("#content-output", Static).render())
                for expected in (
                    "Review the overlapping indicators.",
                    "Several independent signals overlap.",
                    "It may be a legitimate updater.",
                    "Publisher provenance.",
                    "Verify the publisher.",
                    "0.75",
                    "REQUIRED",
                    "85 / 100",
                    "AI DOES NOT MODIFY THIS SCORE",
                ):
                    self.assertIn(expected, rendered)

    async def test_ai_loading_timer_and_worker_keep_interface_responsive(self) -> None:
        app, service = self.make_app()
        provider = BlockingProvider()
        with patch("app.tui.app.create_provider", return_value=provider):
            async with app.run_test(size=(110, 36)) as pilot:
                app.selected_finding = service.finding
                app.execute_text("/ai 18324")
                await pilot.pause(0.1)
                loading = str(app.query_one("#content-output", Static).render())
                self.assertIn("ANALYZING", loading)
                self.assertIn("LOCAL AI ANALYST", loading)
                self.assertTrue(provider.started.is_set())

                app._activity("UI remained responsive")
                app.execute_text("/ai 18324")
                await pilot.pause(1.05)
                loading = str(app.query_one("#content-output", Static).render())
                self.assertRegex(loading, r"Elapsed\s+[1-9]\d*s")
                self.assertIn("UI remained responsive", str(app.query_one("#activity-panel", Static).render()))
                self.assertEqual(provider.calls, 0)

                provider.release.set()
                await pilot.pause(0.2)
                rendered = str(app.query_one("#content-output", Static).render())
                self.assertIn("Status        OK", rendered)
                self.assertEqual(provider.calls, 1)
                self.assertIn("AI analysis completed  ollama", str(app.query_one("#activity-panel", Static).render()))

    async def test_claude_requires_confirmation_and_denial_sends_nothing(self) -> None:
        app, _service = self.make_app(provider="claude")
        provider = RecordingProvider()
        provider.name = "Claude API"
        with (
            patch("app.tui.app.create_provider", return_value=provider),
            patch.dict("os.environ", {"ANTHROPIC_API_KEY": "test-only"}),
            patch("app.tui.app.importlib.util.find_spec", return_value=object()),
        ):
            async with app.run_test(size=(110, 36)) as pilot:
                app.execute_text("/ai 18324")
                await pilot.pause(0.15)
                self.assertIsInstance(app.screen, CloudConsentScreen)
                await pilot.click("#deny-cloud")
                await pilot.pause()
                self.assertEqual(provider.calls, 0)
                self.assertFalse(app.cloud_allowed)

    async def test_claude_without_api_key_has_clean_configuration_message(self) -> None:
        app, service = self.make_app(provider="claude")
        app.selected_finding = service.finding
        with patch.dict("os.environ", {}, clear=True):
            async with app.run_test(size=(110, 36)) as pilot:
                app.execute_text("/ai 18324")
                await pilot.pause()
                rendered = str(app.query_one("#content-output", Static).render())
                self.assertIn("CLAUDE NOT CONFIGURED", rendered)
                self.assertIn("Use /provider ollama", rendered)
                self.assertIn("85 / 100", rendered)
                self.assertIsNot(app.screen, CloudConsentScreen)

    async def test_ai_errors_preserve_and_render_deterministic_verdict(self) -> None:
        app, service = self.make_app()
        async with app.run_test(size=(110, 36)) as pilot:
            for status in ("TIMEOUT", "RESPONSE ERROR", "UNAVAILABLE"):
                with self.subTest(status=status):
                    app._show_ai(
                        service.finding,
                        AIResult("Ollama", "llama3.2:latest", status, error=f"Safe {status} detail"),
                    )
                    await pilot.pause()
                    rendered = str(app.query_one("#content-output", Static).render())
                    self.assertIn(status, rendered)
                    self.assertIn("85 / 100", rendered)
                    self.assertIn("CRITICAL", rendered)
                    self.assertIn("deterministic investigation remains valid", rendered)
                    self.assertIn("No remediation action was performed", rendered)
                    self.assertEqual(service.finding.risk.score, 85)

    async def test_long_ai_analysis_is_scrollable_with_fixed_command_dock(self) -> None:
        app, service = self.make_app()
        long_item = "Long normalized explanation for projector readability. " * 20
        analysis = AIAnalysis(
            assessment=long_item * 3,
            why_it_matters=[long_item] * 3,
            benign_possibilities=[long_item] * 3,
            missing_evidence=[long_item] * 3,
            recommended_checks=[long_item] * 3,
            confidence=0.5,
            requires_human_review=True,
        )
        async with app.run_test(size=(90, 24)) as pilot:
            app._show_ai(service.finding, AIResult("Ollama", "llama3.2:latest", "OK", analysis=analysis))
            await pilot.pause()
            scroll = app.query_one("#content-scroll", VerticalScroll)
            self.assertGreater(scroll.max_scroll_y, 0)
            scroll.focus()
            await pilot.press("pagedown")
            await pilot.pause()
            self.assertGreater(scroll.scroll_y, 0)
            self.assertTrue(app.query_one("#command-dock").display)
            self.assertTrue(app.query_one("#key-footer").display)

    async def test_small_terminal_collapses_secondary_panels(self) -> None:
        app, _service = self.make_app()
        async with app.run_test(size=(60, 18)) as pilot:
            await pilot.pause()
            self.assertFalse(app.query_one("#identity-panel").display)
            self.assertFalse(app.query_one("#activity-panel").display)
            app.execute_text("/help")
            self.assertIn("COMMAND HELP", str(app.query_one("#view-title", Static).render()))


if __name__ == "__main__":
    unittest.main()
