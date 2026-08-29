from __future__ import annotations

from collections import deque
from datetime import datetime

from textual.widgets import Static


class ActivityLog(Static):
    def __init__(self) -> None:
        super().__init__(id="activity-panel", markup=True)
        self.entries: deque[str] = deque(maxlen=4)

    def add(self, message: str) -> None:
        stamp = datetime.now().strftime("%H:%M")
        self.entries.appendleft(f"[dim]{stamp}[/]  {message}")
        self.refresh_entries()

    def clear_entries(self) -> None:
        self.entries.clear()
        self.refresh_entries()

    def refresh_entries(self) -> None:
        body = "\n".join(self.entries) if self.entries else "[dim]No recent activity[/]"
        self.update(f"[bold #ff8a1f]RECENT ACTIVITY[/]\n{body}")
