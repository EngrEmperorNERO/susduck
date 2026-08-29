from __future__ import annotations

import json
import platform
import shutil
import subprocess

from ..models import CollectorResult, SecurityPosture

SECURITY_SCRIPT = r"""
$result = [ordered]@{}
$result.windows_version = [System.Environment]::OSVersion.VersionString
try { $result.defender_service = (Get-Service -Name WinDefend -ErrorAction Stop).Status.ToString() } catch { $result.defender_service = 'Unavailable' }
try { $result.real_time_protection = if ((Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled) { 'Enabled' } else { 'Disabled' } } catch { $result.real_time_protection = 'Unavailable' }
try {
  $profiles = Get-NetFirewallProfile -ErrorAction Stop
  foreach ($name in @('Domain','Private','Public')) {
    $profile = $profiles | Where-Object Name -eq $name
    $result[('firewall_' + $name.ToLower())] = if ($profile.Enabled) { 'Enabled' } else { 'Disabled' }
  }
} catch {
  $result.firewall_domain = 'Unavailable'; $result.firewall_private = 'Unavailable'; $result.firewall_public = 'Unavailable'
}
try { $result.antivirus_products = @((Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop).displayName) } catch { $result.antivirus_products = @() }
try { $result.secure_boot = if (Confirm-SecureBootUEFI -ErrorAction Stop) { 'Enabled' } else { 'Disabled' } } catch { $result.secure_boot = 'Unavailable' }
try {
  $uac = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA
  $result.uac = if ($uac -eq 1) { 'Enabled' } else { 'Disabled' }
} catch { $result.uac = 'Unavailable' }
$result | ConvertTo-Json -Compress -Depth 3
""".strip()
POWERSHELL_TIMEOUT_SECONDS = 8


def collect_security() -> tuple[SecurityPosture, CollectorResult]:
    posture = SecurityPosture(windows_version=f"{platform.system()} {platform.release()} ({platform.version()})")
    if platform.system() != "Windows":
        return posture, CollectorResult("UNAVAILABLE", "Windows security posture is Windows-only.")
    executable = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    if executable is None:
        return posture, CollectorResult("UNAVAILABLE", "PowerShell is unavailable.")
    try:
        completed = subprocess.run(
            [executable, "-NoProfile", "-NonInteractive", "-Command", SECURITY_SCRIPT],
            capture_output=True, text=True, timeout=POWERSHELL_TIMEOUT_SECONDS, check=False, shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            message = next((line.strip() for line in completed.stderr.splitlines() if line.strip()), "Security cmdlets unavailable.")
            return posture, CollectorResult("PARTIAL", message[:240])
        data = json.loads(completed.stdout)
        posture = SecurityPosture(
            windows_version=str(data.get("windows_version", posture.windows_version)),
            defender_service=str(data.get("defender_service", "Unavailable")),
            real_time_protection=str(data.get("real_time_protection", "Unavailable")),
            firewall_domain=str(data.get("firewall_domain", "Unavailable")),
            firewall_private=str(data.get("firewall_private", "Unavailable")),
            firewall_public=str(data.get("firewall_public", "Unavailable")),
            antivirus_products=[str(item) for item in data.get("antivirus_products", [])],
            secure_boot=str(data.get("secure_boot", "Unavailable")),
            uac=str(data.get("uac", "Unavailable")),
        )
        values = [posture.defender_service, posture.real_time_protection, posture.firewall_domain]
        status = "PARTIAL" if "Unavailable" in values else "OK"
        return posture, CollectorResult(status, "Some Windows security features were unavailable." if status == "PARTIAL" else None)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return posture, CollectorResult("UNAVAILABLE", str(exc))
