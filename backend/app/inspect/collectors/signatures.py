from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from ..models import CollectorResult

SIGNATURE_SCRIPT = r"""
param([string]$TargetPath)
try {
  $sig = Get-AuthenticodeSignature -LiteralPath $TargetPath -ErrorAction Stop
  [pscustomobject]@{ status = [string]$sig.Status; signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' } } | ConvertTo-Json -Compress
} catch {
  [pscustomobject]@{ status = 'UnknownError'; signer = ''; error = $_.Exception.Message } | ConvertTo-Json -Compress
}
""".strip()


def sha256_file(path: str) -> str:
    if not path:
        return "HASH_UNAVAILABLE"
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as executable:
            for block in iter(lambda: executable.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest().upper()
    except (OSError, PermissionError):
        return "HASH_UNAVAILABLE"


def collect_signature(path: str) -> tuple[str, str, CollectorResult]:
    if platform.system() != "Windows":
        return "Unavailable", "", CollectorResult("UNAVAILABLE", "Authenticode is Windows-only.")
    if not path or not os.path.isfile(path):
        return "Unavailable", "", CollectorResult("UNAVAILABLE", "Executable file is unavailable.")
    executable = _powershell_executable()
    if executable is None:
        return "Unavailable", "", CollectorResult("UNAVAILABLE", "PowerShell is unavailable.")
    try:
        completed = subprocess.run(
            [executable, "-NoProfile", "-NonInteractive", "-Command", SIGNATURE_SCRIPT, path],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return "UnknownError", "", CollectorResult("PARTIAL", completed.stderr.strip() or "Signature check failed.")
        payload = json.loads(completed.stdout)
        status = _normalize_signature_status(str(payload.get("status", "UnknownError")))
        result = CollectorResult("OK" if status != "UnknownError" else "PARTIAL", payload.get("error"))
        return status, str(payload.get("signer", "")), result
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return "Unavailable", "", CollectorResult("UNAVAILABLE", str(exc))


def collect_file_metadata(path: str) -> tuple[str | None, str | None, bool]:
    if not path:
        return None, None, False
    try:
        stat = Path(path).stat()
        created = datetime.fromtimestamp(stat.st_ctime, timezone.utc).astimezone().isoformat()
        modified = datetime.fromtimestamp(stat.st_mtime, timezone.utc).astimezone().isoformat()
        recent = (datetime.now(timezone.utc).timestamp() - stat.st_ctime) <= 7 * 86400
        return created, modified, recent
    except OSError:
        return None, None, False


def _powershell_executable() -> str | None:
    import shutil

    return shutil.which("powershell.exe") or shutil.which("pwsh.exe")


def _normalize_signature_status(status: str) -> str:
    mapping = {
        "valid": "Valid", "notsigned": "NotSigned", "hashmismatch": "HashMismatch",
        "nottrusted": "NotTrusted", "unknownerror": "UnknownError",
    }
    return mapping.get(status.replace(" ", "").lower(), "UnknownError")
