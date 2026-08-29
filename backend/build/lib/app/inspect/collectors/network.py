from __future__ import annotations

import ipaddress
import socket
from typing import Any, Iterable

import psutil

from ..models import CollectorResult, NetworkConnection


def is_external_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        return not (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified)
    except ValueError:
        return False


def normalize_connection(connection: Any, process_names: dict[int, str] | None = None) -> NetworkConnection:
    process_names = process_names or {}
    local_host, local_port = _address_parts(getattr(connection, "laddr", None))
    remote_host, remote_port = _address_parts(getattr(connection, "raddr", None))
    family = getattr(connection, "family", socket.AF_INET)
    sock_type = getattr(connection, "type", socket.SOCK_STREAM)
    protocol = "UDP" if sock_type == socket.SOCK_DGRAM else "TCP"
    if family == socket.AF_INET6:
        protocol += "6"
    pid = getattr(connection, "pid", None)
    status = getattr(connection, "status", None) or "NONE"
    return NetworkConnection(
        pid=pid,
        process_name=process_names.get(pid, "Unknown"),
        protocol=protocol,
        local_address=local_host,
        local_port=local_port,
        remote_address=remote_host,
        remote_port=remote_port,
        status=str(status),
        external=bool(remote_host and is_external_address(remote_host)),
    )


def collect_network(
    external_only: bool = False,
    connections: Iterable[Any] | None = None,
) -> tuple[list[NetworkConnection], CollectorResult]:
    names: dict[int, str] = {}
    try:
        for process in psutil.process_iter(["pid", "name"], ad_value=None):
            try:
                names[int(process.info["pid"])] = process.info.get("name") or "Unknown"
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, KeyError, TypeError):
                continue
        raw = connections if connections is not None else psutil.net_connections(kind="inet")
        normalized = [normalize_connection(item, names) for item in raw]
        if external_only:
            normalized = [item for item in normalized if item.external]
        return normalized, CollectorResult()
    except psutil.AccessDenied:
        return [], CollectorResult("PARTIAL", "Permission required for some network connections.")
    except (OSError, RuntimeError) as exc:
        return [], CollectorResult("UNAVAILABLE", str(exc))


def _address_parts(address: Any) -> tuple[str, int | None]:
    if not address:
        return "", None
    try:
        if hasattr(address, "ip"):
            return str(address.ip), int(address.port)
        return str(address[0]), int(address[1])
    except (IndexError, TypeError, ValueError, AttributeError):
        return str(address), None

