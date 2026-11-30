"""Shared data models for security findings, module results, and risk scoring."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Finding:
    """Represents a single security or system observation."""

    id: str
    module: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    description: str
    evidence: str
    remediation: str
    cvss_estimate: float = 0.0
    category: str = "General"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ModuleReport:
    """Result returned by an individual assessment module."""

    module: str
    status: str
    summary: str
    metrics: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "status": self.status,
            "summary": self.summary,
            "metrics": self.metrics,
            "findings": [f.to_dict() for f in self.findings],
            "timestamp": self.timestamp,
        }
