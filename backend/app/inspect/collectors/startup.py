from __future__ import annotations

import json
import os
import platform
import re
import subprocess
from pathlib import Path

from ..models import CollectorResult, PersistenceItem
from ..redaction import redact_text

SERVICE_SCRIPT = r"""
Get-CimInstance Win32_Service -ErrorAction Stop |
  Select-Object Name,State,StartMode,PathName |
  ConvertTo-Json -Compress -Depth 3
""".strip()
POWERSHELL_TIMEOUT_SECONDS = 8


def collect_startup() -> tuple[list[PersistenceItem], CollectorResult]:
    if platform.system() != "Windows":
        return [], CollectorResult("UNAVAILABLE", "Startup persistence collection is Windows-only.")
    items: list[PersistenceItem] = []
    errors: list[str] = []
    _collect_registry(items, errors)
    _collect_startup_folders(items, errors)
    _collect_services(items, errors)
    if errors and items:
        return items, CollectorResult("PARTIAL", "; ".join(errors))
    if errors:
        return items, CollectorResult("UNAVAILABLE", "; ".join(errors))
    return items, CollectorResult()


def command_references_path(command: str, executable_path: str) -> bool:
    if not command or not executable_path:
        return False
    command_norm = command.replace("/", "\\").lower()
    path_norm = executable_path.replace("/", "\\").lower()
    return path_norm in command_norm or Path(path_norm).name in command_norm


def _collect_registry(items: list[PersistenceItem], errors: list[str]) -> None:
    try:
        import winreg
    except ImportError:
        errors.append("Registry API unavailable")
        return
    keys = [
        (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    for hive, label, key_path in keys:
        try:
            with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                        items.append(PersistenceItem("registry_run", name, f"{label}\\{key_path}", redact_text(str(value))))
                        index += 1
                    except OSError:
                        break
        except FileNotFoundError:
            continue
        except PermissionError:
            errors.append(f"Permission required: {label}\\{key_path}")
        except OSError as exc:
            errors.append(f"Registry unavailable: {exc}")


def _collect_startup_folders(items: list[PersistenceItem], errors: list[str]) -> None:
    appdata = os.getenv("APPDATA")
    programdata = os.getenv("PROGRAMDATA")
    candidates: list[Path] = []
    if appdata:
        candidates.append(Path(appdata) / "Microsoft/Windows/Start Menu/Programs/Startup")
    if programdata:
        candidates.append(Path(programdata) / "Microsoft/Windows/Start Menu/Programs/Startup")
    for folder in candidates:
        try:
            for entry in folder.iterdir():
                items.append(PersistenceItem("startup_folder", entry.name, str(folder), str(entry)))
        except FileNotFoundError:
            continue
        except PermissionError:
            errors.append(f"Permission required: {folder}")
        except OSError as exc:
            errors.append(f"Startup folder unavailable: {exc}")


def _collect_services(items: list[PersistenceItem], errors: list[str]) -> None:
    executable = _powershell_executable()
    if executable is None:
        errors.append("PowerShell unavailable for service inventory")
        return
    try:
        completed = subprocess.run(
            [executable, "-NoProfile", "-NonInteractive", "-Command", SERVICE_SCRIPT],
            capture_output=True, text=True, timeout=POWERSHELL_TIMEOUT_SECONDS, check=False, shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if completed.returncode != 0:
            errors.append(_short_error(completed.stderr, "Service inventory failed"))
            return
        if not completed.stdout.strip():
            return
        payload = json.loads(completed.stdout)
        if isinstance(payload, dict):
            payload = [payload]
        for service in payload:
            command = redact_text(str(service.get("PathName") or ""))
            items.append(PersistenceItem(
                kind="service",
                name=str(service.get("Name") or "Unknown"),
                location="Windows Services",
                command=command,
                status=str(service.get("State") or "Unknown"),
                start_type=str(service.get("StartMode") or "Unknown"),
                executable_path=_extract_executable(command),
            ))
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        errors.append(f"Service inventory unavailable: {exc}")


def _extract_executable(command: str) -> str:
    quoted = re.match(r'^\s*"([^"]+)"', command)
    if quoted:
        return quoted.group(1)
    executable = re.match(r"^\s*(.*?\.exe)(?:\s|$)", command, re.IGNORECASE)
    return executable.group(1) if executable else ""


def _powershell_executable() -> str | None:
    import shutil

    return shutil.which("powershell.exe") or shutil.which("pwsh.exe")


def _short_error(value: str, fallback: str) -> str:
    first_line = next((line.strip() for line in value.splitlines() if line.strip()), fallback)
    return first_line[:240]
