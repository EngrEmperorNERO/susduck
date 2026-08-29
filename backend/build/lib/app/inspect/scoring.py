from __future__ import annotations

from pathlib import PureWindowsPath

from .models import ProcessEvidence, RiskAssessment, RiskReason


def classify_score(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 45:
        return "Medium"
    if score >= 25:
        return "Low"
    return "Informational"


def score_process(process: ProcessEvidence) -> RiskAssessment:
    reasons: list[RiskReason] = []
    path = process.exe.replace("/", "\\").lower()

    def add(points: int, rule: str) -> None:
        reasons.append(RiskReason(points, rule))

    if process.signature_status == "NotSigned":
        add(15, "unsigned executable")
    if _in_segment(path, "temp"):
        add(20, "executable in Temp")
    elif "\\appdata\\" in path:
        add(10, "executable in AppData")
    if _in_segment(path, "downloads"):
        add(10, "executable in Downloads")
    if "\\users\\public\\" in path:
        add(10, "executable in Public user-writable path")
    if process.persistence:
        add(20, "startup persistence reference")
    if _suspicious_parent_child(process.parent_name, process.name):
        add(15, "unusual parent-child relationship")
    external = any(connection.external for connection in process.connections)
    if external:
        add(5, "external network connection")
        if any(reason.points > 0 and reason.rule != "external network connection" for reason in reasons):
            add(10, "external connection correlated with other indicators")
    if process.recently_created:
        add(10, "recently created executable")
    if process.path_missing and process.exe:
        add(25, "executable path missing after launch")
    signer = process.signer.lower()
    if process.signature_status == "Valid" and ("microsoft" in signer or "windows" in signer):
        add(-25, "valid Microsoft/Windows signature")
    if "\\program files\\" in path or "\\program files (x86)\\" in path:
        add(-10, "trusted Program Files location")
    if "\\windows\\system32\\" in path or "\\windows\\syswow64\\" in path:
        add(-15, "trusted Windows system location")

    score = max(0, min(100, sum(reason.points for reason in reasons)))
    checks = [
        "Verify the executable publisher and installation source.",
        "Compare the SHA-256 with an approved software inventory.",
        "Review the parent process and redacted command line.",
        "Review correlated persistence and network activity.",
    ]
    return RiskAssessment(score, classify_score(score), reasons, checks)


def _in_segment(path: str, name: str) -> bool:
    try:
        return name.lower() in {part.lower() for part in PureWindowsPath(path).parts}
    except (TypeError, ValueError):
        return False


def _suspicious_parent_child(parent: str, child: str) -> bool:
    parent = parent.lower()
    child = child.lower()
    shells = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe"}
    office = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
    child_shells = shells | {"mshta.exe", "rundll32.exe", "regsvr32.exe"}
    if parent in office and child in child_shells:
        return True
    return parent in shells and child not in shells and child not in {"python.exe", "pythonw.exe"}
