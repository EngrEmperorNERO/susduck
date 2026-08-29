from __future__ import annotations

import getpass
import platform
import socket

from ..models import SystemInfo


def collect_system() -> SystemInfo:
    administrator = "Unknown"
    if platform.system() == "Windows":
        try:
            import ctypes

            administrator = "Yes" if ctypes.windll.shell32.IsUserAnAdmin() else "No"
        except (AttributeError, OSError):
            pass
    return SystemInfo(
        os=f"{platform.system()} {platform.release()} ({platform.version()})",
        hostname=socket.gethostname(),
        user=getpass.getuser(),
        administrator=administrator,
    )

