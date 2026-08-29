from __future__ import annotations

from rich.markup import escape

from app.inspect.models import AIResult, ProcessFinding


def render_ai_loading(
    finding: ProcessFinding,
    provider: str,
    model: str,
    elapsed_seconds: int,
) -> str:
    locality = "LOCAL AI ANALYST" if provider.lower() == "ollama" else "AI ANALYST"
    stage = (
        "Preparing normalized evidence..."
        if elapsed_seconds < 1
        else "Waiting for the model to interpret deterministic findings..."
    )
    return (
        f"[bold #ff8a1f]{locality}[/]\n\n"
        f"[bold]Provider[/]      {escape(_provider_label(provider))}\n"
        f"[bold]Model[/]         {escape(model)}\n"
        "[bold]Status[/]        [bold #ffc14d]ANALYZING[/]\n"
        f"[bold]Elapsed[/]       {elapsed_seconds}s\n\n"
        f"[#e8e5df]{stage}[/]\n"
        "[dim]The model receives only normalized, redacted evidence. No endpoint actions are available.[/]\n\n"
        f"{_deterministic_verdict(finding)}"
    )


def render_ai_result(finding: ProcessFinding, result: AIResult) -> str:
    status_style = {
        "OK": "bold #8bd17c",
        "TIMEOUT": "bold #ffc14d",
        "RESPONSE ERROR": "bold #ffc14d",
        "UNAVAILABLE": "bold #ffc14d",
    }.get(result.status, "bold #e8e5df")
    metadata = (
        "[bold #ff8a1f]AI ANALYST  EXPLANATION ONLY[/]\n\n"
        f"[bold]Provider[/]      {escape(result.provider)}\n"
        f"[bold]Model[/]         {escape(result.model)}\n"
        f"[bold]Status[/]        [{status_style}]{escape(result.status)}[/]\n"
    )
    if result.analysis is None:
        error = escape(result.error or "AI analysis did not return a usable response.")
        return (
            f"{metadata}\n[bold #ff8a1f]AI ANALYSIS UNAVAILABLE[/]\n\n{error}\n\n"
            f"{_deterministic_verdict(finding)}\n"
            "[dim]The deterministic investigation remains valid.\n"
            "No remediation action was performed.[/]"
        )

    analysis = result.analysis
    review = "[bold #ff5c5c]REQUIRED[/]" if analysis.requires_human_review else "Not required"
    return (
        f"{metadata}"
        f"[bold]Confidence[/]    {analysis.confidence:.2f}\n"
        f"[bold]Human Review[/]  {review}\n\n"
        f"[bold #ff8a1f]ASSESSMENT[/]\n\n{escape(analysis.assessment)}\n\n"
        f"[bold #ff8a1f]WHY IT MATTERS[/]\n\n{_bullets(analysis.why_it_matters)}\n\n"
        f"[bold #ff8a1f]BENIGN POSSIBILITIES[/]\n\n{_bullets(analysis.benign_possibilities)}\n\n"
        f"[bold #ff8a1f]MISSING EVIDENCE[/]\n\n{_bullets(analysis.missing_evidence)}\n\n"
        f"[bold #ff8a1f]RECOMMENDED CHECKS[/]\n\n{_numbered(analysis.recommended_checks)}\n\n"
        f"{_deterministic_verdict(finding)}\n"
        "[dim]The provider did not alter the deterministic score.\n"
        "No remediation action was performed.[/]"
    )


def _deterministic_verdict(finding: ProcessFinding) -> str:
    classification = escape(finding.risk.classification.upper())
    risk_style = "bold #ff5c5c" if finding.risk.classification == "Critical" else "bold #ffc14d"
    return (
        "[bold #ff8a1f]DETERMINISTIC VERDICT[/]\n\n"
        f"[{risk_style}]{finding.risk.score} / 100    {classification}[/]\n"
        "[bold #ffc14d]AI DOES NOT MODIFY THIS SCORE[/]\n"
    )


def _bullets(values: list[str]) -> str:
    return "\n".join(f"  • {escape(value)}" for value in values) or "  • None supplied"


def _numbered(values: list[str]) -> str:
    return "\n".join(f"  {index}. {escape(value)}" for index, value in enumerate(values, 1)) or "  1. None supplied"


def _provider_label(provider: str) -> str:
    return "Ollama" if provider.lower() == "ollama" else provider
