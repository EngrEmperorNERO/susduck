from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from typing import Any


@dataclass(slots=True)
class CollectorResult:
    status: str = "OK"
    message: str | None = None


@dataclass(slots=True)
class NetworkConnection:
    pid: int | None
    process_name: str = "Unknown"
    protocol: str = "TCP"
    local_address: str = ""
    local_port: int | None = None
    remote_address: str = ""
    remote_port: int | None = None
    status: str = "UNKNOWN"
    external: bool = False


@dataclass(slots=True)
class PersistenceItem:
    kind: str
    name: str
    location: str
    command: str = ""
    status: str = "Unknown"
    start_type: str = "Unknown"
    executable_path: str = ""


@dataclass(slots=True)
class ProcessEvidence:
    pid: int
    ppid: int | None = None
    name: str = "Unknown"
    exe: str = ""
    username: str = "Unavailable"
    cmdline: list[str] = field(default_factory=list)
    create_time: str | None = None
    status: str = "Unknown"
    cpu_percent: float | None = None
    memory_percent: float | None = None
    cwd: str = ""
    parent_name: str = "Unknown"
    ancestry: list[dict[str, Any]] = field(default_factory=list)
    signature_status: str = "Unavailable"
    signer: str = ""
    sha256: str = "HASH_UNAVAILABLE"
    file_created: str | None = None
    file_modified: str | None = None
    path_missing: bool = False
    recently_created: bool = False
    persistence: list[PersistenceItem] = field(default_factory=list)
    connections: list[NetworkConnection] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class RiskReason:
    points: int
    rule: str


@dataclass(slots=True)
class RiskAssessment:
    score: int
    classification: str
    reasons: list[RiskReason] = field(default_factory=list)
    recommended_checks: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ProcessFinding:
    process: ProcessEvidence
    risk: RiskAssessment


@dataclass(slots=True)
class SystemInfo:
    os: str
    hostname: str
    user: str
    administrator: str


@dataclass(slots=True)
class SecurityPosture:
    windows_version: str = "Unavailable"
    defender_service: str = "Unavailable"
    real_time_protection: str = "Unavailable"
    firewall_domain: str = "Unavailable"
    firewall_private: str = "Unavailable"
    firewall_public: str = "Unavailable"
    antivirus_products: list[str] = field(default_factory=list)
    secure_boot: str = "Unavailable"
    uac: str = "Unavailable"


@dataclass(slots=True)
class AIAnalysis:
    assessment: str
    why_it_matters: list[str]
    benign_possibilities: list[str]
    missing_evidence: list[str]
    recommended_checks: list[str]
    confidence: float
    requires_human_review: bool


@dataclass(slots=True)
class AIResult:
    provider: str
    model: str
    status: str
    analysis: AIAnalysis | None = None
    error: str | None = None


def to_dict(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return {key: to_dict(item) for key, item in asdict(value).items()}
    if isinstance(value, dict):
        return {str(key): to_dict(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_dict(item) for item in value]
    return value

