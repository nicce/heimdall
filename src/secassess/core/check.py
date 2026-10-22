"""Check abstraction and scan context."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

from secassess.core.models import Finding, Reference, Severity, Status

CHECK_ID_PATTERN = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")


class SkipCheck(Exception):  # noqa: N818 - control-flow signal, not an error
    """Raised by a check to signal it is not applicable in the current context."""


class MissingClientError(LookupError):
    """Raised when a check requests an API client that is not configured."""


@dataclass(frozen=True, slots=True)
class CheckMetadata:
    """Static, introspectable description of a check."""

    id: str
    title: str
    description: str
    provider: str
    scope: str
    severity: Severity
    references: Sequence[Reference] = ()
    remediation: str = ""
    engine: str = "native"
    # Engines such as Prowler yield one finding per external rule, with ids under this prefix.
    finding_prefix: str = ""

    def __post_init__(self) -> None:
        if not CHECK_ID_PATTERN.match(self.id):
            raise ValueError(
                f"Invalid check id {self.id!r}: must be lowercase, dot-namespaced "
                "(e.g. 'gcp.iam.no_primitive_roles')"
            )
        object.__setattr__(self, "references", tuple(self.references))

    def owns(self, check_id: str) -> bool:
        """Whether a finding with this id may be produced by the check."""
        if check_id == self.id:
            return True
        return bool(self.finding_prefix) and check_id.startswith(f"{self.finding_prefix}.")


@dataclass(frozen=True, slots=True)
class ScanContext:
    """Targets and API clients available to checks during a scan."""

    targets: Mapping[str, Any] = field(default_factory=dict)
    clients: Mapping[str, Any] = field(default_factory=dict)

    def client(self, name: str) -> Any:
        try:
            return self.clients[name]
        except KeyError:
            raise MissingClientError(f"API client {name!r} is not configured") from None


class Check(ABC):
    """Base class for all checks. Subclasses set ``metadata`` and implement ``run``."""

    metadata: ClassVar[CheckMetadata]

    @abstractmethod
    def run(self, context: ScanContext) -> Iterable[Finding]:
        """Evaluate the check and yield findings. Must be read-only."""

    def _finding(
        self,
        status: Status,
        resource: str,
        message: str,
        evidence: Mapping[str, Any] | None = None,
    ) -> Finding:
        meta = self.metadata
        return Finding(
            check_id=meta.id,
            status=status,
            severity=meta.severity,
            resource=resource,
            message=message,
            evidence=evidence or {},
            references=meta.references,
            remediation=meta.remediation,
            engine=meta.engine,
        )

    def passed(
        self, resource: str, message: str, evidence: Mapping[str, Any] | None = None
    ) -> Finding:
        return self._finding(Status.PASS, resource, message, evidence)

    def failed(
        self, resource: str, message: str, evidence: Mapping[str, Any] | None = None
    ) -> Finding:
        return self._finding(Status.FAIL, resource, message, evidence)

    def warn(
        self, resource: str, message: str, evidence: Mapping[str, Any] | None = None
    ) -> Finding:
        return self._finding(Status.WARN, resource, message, evidence)

    def manual(
        self, resource: str, message: str, evidence: Mapping[str, Any] | None = None
    ) -> Finding:
        return self._finding(Status.MANUAL, resource, message, evidence)

    def error(
        self, resource: str, message: str, evidence: Mapping[str, Any] | None = None
    ) -> Finding:
        return self._finding(Status.ERROR, resource, message, evidence)

    def skipped(
        self, resource: str, message: str, evidence: Mapping[str, Any] | None = None
    ) -> Finding:
        return self._finding(Status.SKIPPED, resource, message, evidence)
