from __future__ import annotations

from textual.widgets import DataTable

from app.inspect.models import ProcessFinding


class FindingsTable(DataTable[str]):
    def __init__(self) -> None:
        super().__init__(id="findings-table", cursor_type="row", zebra_stripes=True)

    def load_findings(self, findings: list[ProcessFinding], *, scan: bool = False) -> None:
        self.clear(columns=True)
        if scan:
            self.add_columns("Risk", "Source", "PID", "Target", "Finding")
        else:
            self.add_columns("Risk", "PID", "Process", "User", "Path", "Parent", "Signature")
        for finding in findings:
            indicators = ", ".join(reason.rule for reason in finding.risk.reasons if reason.points > 0)
            if scan:
                row = (
                    finding.risk.classification.upper(), "Process", str(finding.process.pid),
                    finding.process.name, indicators or "No scored indicators",
                )
            else:
                row = (
                    finding.risk.classification.upper(), str(finding.process.pid), finding.process.name,
                    finding.process.username, finding.process.exe or "Unavailable",
                    finding.process.parent_name, finding.process.signature_status,
                )
            self.add_row(*row, key=str(finding.process.pid))
        self.display = True
