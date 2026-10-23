"""Core domain values: severities, statuses, control references and findings."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from types import MappingProxyType
from typing import Any

REDACTED = "***REDACTED***"

_SECRET_KEY_PATTERN = re.compile(
    r"password|secret|token|private_?key|credential|api_?key|authorization",
    re.IGNORECASE,
)


class Severity(Enum):
    """Finding/check severity, ordered from INFO (lowest) to CRITICAL (highest)."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank


_SEVERITY_RANK = {severity: rank for rank, severity in enumerate(Severity)}


class Status(StrEnum):
    """Outcome of evaluating a check against a resource."""

    PASS = "PASS"  # noqa: S105 - status value, not a credential
    FAIL = "FAIL"
    WARN = "WARN"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"
    MANUAL = "MANUAL"


@dataclass(frozen=True, slots=True)
class Reference:
    """A pointer to a benchmark control, e.g. CIS GCP 1.4."""

    framework: str
    control_id: str
    version: str | None = None
    url: str | None = None

    def __str__(self) -> str:
        version = f" v{self.version}" if self.version else ""
        return f"{self.framework}{version} {self.control_id}"


def sanitize_evidence(value: Any) -> Any:
    """Return a copy of ``value`` with secret-like keys redacted, recursively."""
    if isinstance(value, Mapping):
        return {
            str(key): REDACTED if _SECRET_KEY_PATTERN.search(str(key)) else sanitize_evidence(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_evidence(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class Assessment:
    """Policy evaluation, retaining the scanner outcome separately from status."""

    original_status: Status
    source: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {
            "original_status": self.original_status.value,
            "source": self.source,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class Finding:
    """Result of evaluating one check against one resource."""

    check_id: str
    status: Status
    severity: Severity
    resource: str
    message: str
    evidence: Mapping[str, Any] = field(default_factory=dict)
    references: Sequence[Reference] = ()
    remediation: str = ""
    assessment: Assessment | None = None
    engine: str = "native"
    provider: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence", MappingProxyType(sanitize_evidence(self.evidence)))
        object.__setattr__(self, "references", tuple(self.references))

    def to_dict(self) -> dict[str, Any]:
        data = {
            "check_id": self.check_id,
            "engine": self.engine,
            "provider": self.provider,
            "status": self.status.value,
            "severity": self.severity.value,
            "resource": self.resource,
            "message": self.message,
            "evidence": dict(self.evidence),
            "references": [
                {
                    "framework": ref.framework,
                    "control_id": ref.control_id,
                    "version": ref.version,
                    "url": ref.url,
                }
                for ref in self.references
            ],
            "remediation": self.remediation,
        }
        if self.assessment is not None:
            data["assessment"] = self.assessment.to_dict()
        return data
