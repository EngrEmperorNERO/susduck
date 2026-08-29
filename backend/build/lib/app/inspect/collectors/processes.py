from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

import psutil

from ..models import CollectorResult, ProcessEvidence
from ..redaction import redact_command_line

FAST_PROCESS_ATTRS = ["pid", "name", "exe", "username", "cmdline"]
DEEP_PROCESS_ATTRS = [
    "pid", "ppid", "name", "exe", "username", "cmdline", "create_time",
    "status", "cpu_percent", "memory_percent", "cwd",
]


def normalize_process(info: dict[str, Any]) -> ProcessEvidence:
    created = info.get("create_time")
    created_text: str | None = None
    if isinstance(created, (float, int)):
        try:
            created_text = datetime.fromtimestamp(created).astimezone().isoformat()
        except (OSError, OverflowError, ValueError):
            created_text = None
    raw_cmdline = info.get("cmdline") or []
    if isinstance(raw_cmdline, str):
        raw_cmdline = [raw_cmdline]
    return ProcessEvidence(
        pid=int(info.get("pid") or 0),
        ppid=_integer_or_none(info.get("ppid")),
        name=str(info.get("name") or "Unknown"),
        exe=str(info.get("exe") or ""),
        username=str(info.get("username") or "Unavailable"),
        cmdline=redact_command_line([str(arg) for arg in raw_cmdline]),
        create_time=created_text,
        status=str(info.get("status") or "Not collected"),
        cpu_percent=_float_or_none(info.get("cpu_percent")),
        memory_percent=_float_or_none(info.get("memory_percent")),
        cwd=str(info.get("cwd") or ""),
        signature_status="Not collected",
        sha256="NOT_COLLECTED",
    )


def collect_processes(process_iter: Iterable[Any] | None = None) -> tuple[list[ProcessEvidence], CollectorResult]:
    records: list[ProcessEvidence] = []
    denied = disappeared = 0
    try:
        if process_iter is None:
            # On Windows, per-process ppid/status/create-time queries dominate inventory
            # latency. psutil builds this map from one system snapshot.
            ppid_reader = getattr(psutil, "_ppid_map", None)
            try:
                ppid_by_pid = ppid_reader() if callable(ppid_reader) else {}
            except (psutil.Error, OSError, RuntimeError):
                # Parent evidence is optional in the fast inventory. A failed
                # snapshot must not prevent the remaining processes appearing.
                ppid_by_pid = {}
            iterator = psutil.process_iter(FAST_PROCESS_ATTRS, ad_value=None)
        else:
            ppid_by_pid = {}
            iterator = process_iter
        for process in iterator:
            try:
                info = process.info if hasattr(process, "info") else process.as_dict(DEEP_PROCESS_ATTRS, ad_value=None)
                if info.get("ppid") is None:
                    info["ppid"] = ppid_by_pid.get(int(info.get("pid") or 0))
                records.append(normalize_process(info))
            except psutil.AccessDenied:
                denied += 1
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                disappeared += 1
            except (OSError, ValueError, TypeError):
                disappeared += 1
    except psutil.AccessDenied as exc:
        return records, CollectorResult("PARTIAL", f"Permission required: {exc}")
    except (OSError, RuntimeError) as exc:
        return records, CollectorResult("UNAVAILABLE", str(exc))
    names = {record.pid: record.name for record in records}
    for record in records:
        if record.ppid is not None:
            record.parent_name = names.get(record.ppid, "Unknown")
    if denied or disappeared:
        return records, CollectorResult("PARTIAL", f"{denied} access denied; {disappeared} disappeared")
    return records, CollectorResult()


def collect_process(pid: int) -> tuple[ProcessEvidence | None, CollectorResult]:
    try:
        process = psutil.Process(pid)
        record = normalize_process(process.as_dict(DEEP_PROCESS_ATTRS, ad_value=None))
        try:
            parent = process.parent()
            if parent:
                record.parent_name = parent.name()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            pass
        record.ancestry = _collect_ancestry(process)
        return record, CollectorResult()
    except psutil.NoSuchProcess:
        return None, CollectorResult("UNAVAILABLE", f"Process {pid} no longer exists.")
    except psutil.AccessDenied:
        return None, CollectorResult("UNAVAILABLE", f"Permission required to inspect process {pid}.")
    except (psutil.ZombieProcess, OSError, ValueError) as exc:
        return None, CollectorResult("UNAVAILABLE", str(exc))


def _collect_ancestry(process: Any, limit: int = 8) -> list[dict[str, Any]]:
    ancestry: list[dict[str, Any]] = []
    current = process
    for _ in range(limit):
        try:
            current = current.parent()
            if current is None:
                break
            ancestry.append({"pid": current.pid, "name": current.name()})
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            break
    return ancestry


def _integer_or_none(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _float_or_none(value: Any) -> float | None:
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None
