from __future__ import annotations

import os
from collections import OrderedDict
from time import perf_counter
from typing import Any, Callable

from app.inspect.collectors.network import collect_network
from app.inspect.collectors.processes import collect_process, collect_processes
from app.inspect.collectors.security import collect_security
from app.inspect.collectors.signatures import collect_file_metadata, collect_signature, sha256_file
from app.inspect.collectors.startup import collect_startup, command_references_path
from app.inspect.collectors.system import collect_system
from app.inspect.demo import load_demo_finding
from app.inspect.models import CollectorResult, ProcessFinding
from app.inspect.scoring import score_process


class InspectionService:
    """Coordinates read-only collectors; it exposes no remediation operations."""

    def __init__(self, metadata_cache_size: int = 256) -> None:
        self._metadata_cache_size = max(1, metadata_cache_size)
        self._metadata_cache: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def overview(
        self,
        demo: bool = False,
        progress: Callable[[str, str], None] | None = None,
    ) -> dict[str, Any]:
        report = progress or (lambda _state, _stage: None)
        if demo:
            report("running", "Loading safe demo fixture")
            finding = load_demo_finding()
            payload = {
                "demo": True,
                "system": {"os": "Windows 11 (demo)", "hostname": "DEMO-PC", "user": "demo", "administrator": "No"},
                "security": {"defender_service": "Running", "real_time_protection": "Enabled", "firewall_domain": "Enabled", "firewall_private": "Enabled", "firewall_public": "Enabled"},
                "inventory": {"processes": 1, "services": 0, "startup_items": 1, "connections": 1, "listeners": 0},
                "findings": [finding],
                "collectors": {"Process Collector": "DEMO", "Network Collector": "DEMO", "Startup Collector": "DEMO", "Security Collector": "DEMO"},
            }
            report("complete", "Loading safe demo fixture")
            return payload
        timings: dict[str, float] = {}
        report("running", "Collecting processes")
        started = perf_counter()
        processes, process_status = collect_processes()
        timings["process_inventory"] = perf_counter() - started
        report("complete", f"Processes collected: {len(processes)}")
        report("running", "Collecting network connections")
        started = perf_counter()
        connections, network_status = collect_network()
        timings["network"] = perf_counter() - started
        report("complete", f"Network connections collected: {len(connections)}")
        report("running", "Collecting startup entries")
        started = perf_counter()
        startup, startup_status = collect_startup()
        timings["startup"] = perf_counter() - started
        report("complete", f"Startup entries collected: {len(startup)}")
        report("running", "Checking security posture")
        started = perf_counter()
        security, security_status = collect_security()
        timings["security"] = perf_counter() - started
        report("complete", "Checking security posture")
        report("running", "Correlating findings")
        started = perf_counter()
        findings = self._correlate(processes, connections, startup)
        timings["correlation_scoring"] = perf_counter() - started
        report("complete", f"Findings correlated: {len(findings)}")
        report("running", "Ranking findings")
        started = perf_counter()
        findings.sort(key=lambda item: (-item.risk.score, item.process.name.lower(), item.process.pid))
        timings["ranking"] = perf_counter() - started
        report("complete", "Ranking findings")
        return {
            "demo": False,
            "system": collect_system(),
            "security": security,
            "inventory": {
                "processes": len(processes),
                "services": sum(item.kind == "service" for item in startup),
                "startup_items": sum(item.kind != "service" for item in startup),
                "connections": len(connections),
                "listeners": sum(item.status.upper() == "LISTEN" for item in connections),
            },
            "findings": findings,
            "collectors": {
                "Process Collector": _status_text(process_status),
                "Network Collector": _status_text(network_status),
                "Startup Collector": _status_text(startup_status),
                "Security Collector": _status_text(security_status),
            },
            "timings": timings,
        }

    def processes(self, demo: bool = False) -> dict[str, Any]:
        if demo:
            return {"demo": True, "findings": [load_demo_finding()], "collector": "DEMO"}
        timings: dict[str, float] = {}
        started = perf_counter()
        processes, process_status = collect_processes()
        timings["process_inventory"] = perf_counter() - started
        started = perf_counter()
        connections, _ = collect_network()
        timings["network"] = perf_counter() - started
        started = perf_counter()
        startup, _ = collect_startup()
        timings["startup"] = perf_counter() - started
        started = perf_counter()
        findings = self._correlate(processes, connections, startup)
        timings["correlation_scoring"] = perf_counter() - started
        findings.sort(key=lambda item: (-item.risk.score, item.process.name.lower(), item.process.pid))
        return {
            "demo": False,
            "findings": findings,
            "collector": _status_text(process_status),
            "timings": timings,
        }

    def network(self, external_only: bool = False, demo: bool = False) -> dict[str, Any]:
        if demo:
            connections = load_demo_finding().process.connections
            return {"demo": True, "connections": connections, "collector": "DEMO"}
        started = perf_counter()
        connections, status = collect_network(external_only=external_only)
        return {
            "demo": False,
            "connections": connections,
            "collector": _status_text(status),
            "timings": {"network": perf_counter() - started},
        }

    def startup(self, demo: bool = False) -> dict[str, Any]:
        if demo:
            return {"demo": True, "items": load_demo_finding().process.persistence, "collector": "DEMO"}
        started = perf_counter()
        items, status = collect_startup()
        return {
            "demo": False,
            "items": items,
            "collector": _status_text(status),
            "timings": {"startup": perf_counter() - started},
        }

    def security(self, demo: bool = False) -> dict[str, Any]:
        if demo:
            overview = self.overview(demo=True)
            return {"demo": True, "security": overview["security"], "collector": "DEMO"}
        started = perf_counter()
        posture, status = collect_security()
        return {
            "demo": False,
            "security": posture,
            "collector": _status_text(status),
            "timings": {"security": perf_counter() - started},
        }

    def process(self, pid: int | None, demo: bool = False) -> tuple[ProcessFinding | None, CollectorResult]:
        if demo:
            return load_demo_finding(), CollectorResult("DEMO")
        if pid is None:
            return None, CollectorResult("UNAVAILABLE", "PID is required unless --demo is used.")
        process, status = collect_process(pid)
        if process is None:
            return None, status
        connections, _ = collect_network()
        process.connections = [item for item in connections if item.pid == pid]
        startup, _ = collect_startup()
        process.persistence = [item for item in startup if _is_persistence_match(item, process.exe)]
        metadata = self._deep_executable_metadata(process.exe)
        process.sha256 = metadata["sha256"]
        process.signature_status = metadata["signature_status"]
        process.signer = metadata["signer"]
        process.file_created = metadata["file_created"]
        process.file_modified = metadata["file_modified"]
        process.recently_created = metadata["recently_created"]
        process.path_missing = metadata["path_missing"]
        return ProcessFinding(process, score_process(process)), status

    def _deep_executable_metadata(self, path: str) -> dict[str, Any]:
        key = os.path.normcase(os.path.abspath(path)) if path else "<missing>"
        cached = self._metadata_cache.get(key)
        if cached is not None:
            self._metadata_cache.move_to_end(key)
            return cached
        try:
            sha256 = sha256_file(path)
        except Exception:
            sha256 = "HASH_UNAVAILABLE"
        try:
            signature_status, signer, _ = collect_signature(path)
        except Exception:
            signature_status, signer = "Unavailable", ""
        try:
            file_created, file_modified, recently_created = collect_file_metadata(path)
        except Exception:
            file_created, file_modified, recently_created = None, None, False
        metadata = {
            "sha256": sha256,
            "signature_status": signature_status,
            "signer": signer,
            "file_created": file_created,
            "file_modified": file_modified,
            "recently_created": recently_created,
            "path_missing": bool(path and not os.path.exists(path)),
        }
        self._metadata_cache[key] = metadata
        self._metadata_cache.move_to_end(key)
        while len(self._metadata_cache) > self._metadata_cache_size:
            self._metadata_cache.popitem(last=False)
        return metadata

    @staticmethod
    def _correlate(processes: list[Any], connections: list[Any], startup: list[Any]) -> list[ProcessFinding]:
        by_pid: dict[int, list[Any]] = {}
        for connection in connections:
            if connection.pid is not None:
                by_pid.setdefault(connection.pid, []).append(connection)
        findings: list[ProcessFinding] = []
        for process in processes:
            process.connections = by_pid.get(process.pid, [])
            process.persistence = [item for item in startup if _is_persistence_match(item, process.exe)]
            findings.append(ProcessFinding(process, score_process(process)))
        return findings


def _status_text(status: CollectorResult) -> str:
    return f"{status.status}: {status.message}" if status.message else status.status


def _is_persistence_match(item: Any, executable_path: str) -> bool:
    if item.kind == "service" and item.start_type.lower() not in {"auto", "automatic"}:
        return False
    return command_references_path(item.command, executable_path)
