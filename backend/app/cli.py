from __future__ import annotations

import argparse
import sys
from typing import Sequence

from app.core.config import load_settings
from app.inspect.analyzer import analyze_finding
from app.inspect.models import AIResult, to_dict
from app.inspect.renderer import (
    disclose_cloud,
    render_ai,
    render_error,
    render_json,
    render_network,
    render_overview,
    render_process,
    render_processes,
    render_security,
    render_startup,
)
from app.providers.base import ProviderError
from app.providers.factory import create_provider
from app.services.inspection import InspectionService


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="susduck", description="Windows-first, read-only endpoint inspection.")
    commands = parser.add_subparsers(dest="command")
    inspect = commands.add_parser("inspect", help="Inspect this endpoint without changing it.")
    inspect.add_argument("--json", action="store_true", help="Emit structured JSON.")
    inspect.add_argument("--demo", action="store_true", help="Use a clearly labeled static demo fixture.")
    inspect_commands = inspect.add_subparsers(dest="inspect_command")

    overview = inspect_commands.add_parser("overview", help="Show the full endpoint overview.")
    _common_output_flags(overview)
    processes = inspect_commands.add_parser("processes", help="Show a prioritized process inventory.")
    _common_output_flags(processes)
    network = inspect_commands.add_parser("network", help="Show active and listening network connections.")
    network.add_argument("--external", action="store_true", help="Show external remote connections only.")
    _common_output_flags(network)
    startup = inspect_commands.add_parser("startup", help="Show startup and persistence inventory.")
    _common_output_flags(startup)
    security = inspect_commands.add_parser("security", help="Show Windows security posture.")
    _common_output_flags(security)
    process = inspect_commands.add_parser("process", help="Deeply inspect one process.")
    process.add_argument("pid", nargs="?", type=int, help="Process identifier (omit with --demo).")
    process.add_argument("--ai", action="store_true", help="Add explanatory AI analysis.")
    process.add_argument("--provider", choices=["ollama", "claude"], help="AI provider; default is SUSDUCK_AI_PROVIDER or ollama.")
    process.add_argument("--allow-cloud-ai", action="store_true", help="Explicitly permit sending redacted evidence to Claude API.")
    _common_output_flags(process)
    return parser


def _common_output_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit structured JSON.")
    parser.add_argument("--demo", action="store_true", default=argparse.SUPPRESS, help="Use a static demo fixture, not live data.")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        from app.tui import launch_tui

        return launch_tui()
    if args.command != "inspect":
        parser.print_help()
        return 2
    service = InspectionService()
    operation = args.inspect_command or "overview"
    demo = bool(getattr(args, "demo", False))
    as_json = bool(getattr(args, "json", False))

    if operation == "overview":
        payload = service.overview(demo=demo)
        render_json(payload) if as_json else render_overview(payload)
        return 0
    if operation == "processes":
        payload = service.processes(demo=demo)
        render_json(payload) if as_json else render_processes(payload)
        return 0
    if operation == "network":
        external = bool(getattr(args, "external", False))
        payload = service.network(external_only=external, demo=demo)
        render_json(payload) if as_json else render_network(payload, external_only=external)
        return 0
    if operation == "startup":
        payload = service.startup(demo=demo)
        render_json(payload) if as_json else render_startup(payload)
        return 0
    if operation == "security":
        payload = service.security(demo=demo)
        render_json(payload) if as_json else render_security(payload)
        return 0
    if operation == "process":
        return _run_process(parser, service, args, demo, as_json)
    parser.error(f"Unknown inspect command: {operation}")
    return 2


def _run_process(
    parser: argparse.ArgumentParser,
    service: InspectionService,
    args: argparse.Namespace,
    demo: bool,
    as_json: bool,
) -> int:
    if args.pid is None and not demo:
        parser.error("inspect process requires PID unless --demo is used")
    if args.provider and not args.ai:
        parser.error("--provider requires --ai")
    finding, status = service.process(args.pid, demo=demo)
    if finding is None:
        render_error(status.message or "Process evidence is unavailable.")
        return 2

    ai_result: AIResult | None = None
    if args.ai:
        settings = load_settings()
        provider_name = args.provider or settings.ai_provider
        if provider_name not in {"ollama", "claude"}:
            ai_result = AIResult(provider_name, "Unknown", "UNAVAILABLE", error=f"Invalid configured provider: {provider_name}")
        elif provider_name == "claude" and not (args.allow_cloud_ai or settings.cloud_ai_accepted):
            disclose_cloud()
            if not _confirm_cloud():
                ai_result = AIResult("Claude API", settings.claude_model or "Not configured", "UNAVAILABLE", error="Cloud AI analysis was not authorized; no evidence was sent.")
        if ai_result is None:
            try:
                provider = create_provider(provider_name, settings)
                ai_result = analyze_finding(finding, provider)
            except ProviderError as exc:
                ai_result = AIResult(provider_name, "Unknown", "UNAVAILABLE", error=str(exc))

    if as_json:
        render_json({"demo": demo, "finding": to_dict(finding), "ai": to_dict(ai_result) if ai_result else None})
    else:
        render_process(finding, demo=demo)
        if ai_result:
            render_ai(ai_result)
    return 0


def _confirm_cloud() -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        answer = input("Continue with cloud analysis? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in {"y", "yes"}


if __name__ == "__main__":
    raise SystemExit(main())
