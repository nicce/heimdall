"""Safe execution of checks."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from heimdall.core.check import Check, MissingClientError, ScanContext, SkipCheck
from heimdall.core.models import Finding, Severity, Status, sanitize_evidence
from heimdall.core.security_analysis import SecurityAnalysisResult

_STATUS_ORDER = {
    status: index
    for index, status in enumerate(
        (Status.FAIL, Status.WARN, Status.ERROR, Status.MANUAL, Status.SKIPPED, Status.PASS)
    )
}


def _sort_key(finding: Finding) -> tuple[int, int, str, str, str, str]:
    """Failures first, then highest severity, so reports read in triage order."""
    return (
        _STATUS_ORDER[finding.status],
        -finding.severity.rank,
        finding.check_id,
        finding.resource,
        finding.provider,
        finding.engine,
    )


@dataclass(frozen=True, slots=True)
class ProviderRun:
    """Coverage and operational outcome of one provider in an assessment."""

    provider: str
    state: str
    requested_scope: Mapping[str, object] = field(default_factory=dict)
    resolved_scope: Mapping[str, object] = field(default_factory=dict)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    checks: Sequence[str] = ()
    counts: Mapping[str, int] = field(default_factory=dict)
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "state": self.state,
            "requested_scope": sanitize_evidence(self.requested_scope),
            "resolved_scope": sanitize_evidence(self.resolved_scope),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "checks": list(self.checks),
            "counts": dict(self.counts),
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class Assessment:
    """Execution coverage, independent of finding assessment policy."""

    providers: Sequence[ProviderRun]
    completeness: str

    def to_dict(self) -> dict[str, object]:
        return {
            "completeness": self.completeness,
            "providers": [run.to_dict() for run in self.providers],
        }


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Outcome of a scan: all findings plus timing and executed check ids."""

    started_at: datetime
    finished_at: datetime
    checks: Sequence[str] = ()
    findings: Sequence[Finding] = field(default_factory=tuple)
    assessment: Assessment | None = None
    security_analysis: SecurityAnalysisResult | None = None

    def summary(self) -> dict[Status, int]:
        counts = Counter(finding.status for finding in self.findings)
        return {status: counts.get(status, 0) for status in Status}

    def has_failures(self, min_severity: Severity = Severity.INFO) -> bool:
        return any(
            finding.status is Status.FAIL and finding.severity >= min_severity
            for finding in self.findings
        )


ProgressCallback = Callable[[int, int, str], None]
"""Called as ``(index, total, check_id)`` just before each check runs (index is 1-based)."""


class Runner:
    """Runs checks against a context, isolating failures per check."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._clock = clock or (lambda: datetime.now(UTC))

    def run(
        self,
        checks: Iterable[type[Check]],
        context: ScanContext,
        on_progress: ProgressCallback | None = None,
        on_complete: ProgressCallback | None = None,
    ) -> ScanResult:
        started_at = self._clock()
        executed: list[str] = []
        findings: list[Finding] = []
        planned = list(checks)
        for index, check_cls in enumerate(planned, start=1):
            if on_progress is not None:
                on_progress(index, len(planned), check_cls.metadata.id)
            executed.append(check_cls.metadata.id)
            findings.extend(self._run_one(check_cls, context))
            if on_complete is not None:
                on_complete(index, len(planned), check_cls.metadata.id)
        return ScanResult(
            started_at=started_at,
            finished_at=self._clock(),
            checks=tuple(sorted(executed)),
            findings=tuple(sorted(findings, key=_sort_key)),
        )

    def _run_one(self, check_cls: type[Check], context: ScanContext) -> list[Finding]:
        meta = check_cls.metadata
        check = check_cls()
        try:
            produced = list(check.run(context))
        except (SkipCheck, MissingClientError) as exc:
            return [self._synthetic(check_cls, Status.SKIPPED, _message(exc))]
        except Exception as exc:  # noqa: BLE001 - one failing check must not abort the scan
            return [
                self._synthetic(
                    check_cls, Status.ERROR, f"Check raised {type(exc).__name__}: {exc}"
                )
            ]

        if not produced:
            return [self._synthetic(check_cls, Status.SKIPPED, "No resources were evaluated")]

        results: list[Finding] = []
        for finding in produced:
            if not isinstance(finding, Finding) or not meta.owns(finding.check_id):
                got = finding.check_id if isinstance(finding, Finding) else type(finding).__name__
                results.append(
                    self._synthetic(
                        check_cls,
                        Status.ERROR,
                        f"Contract violation: check produced finding for {got!r}",
                    )
                )
            else:
                results.append(replace(finding, engine=meta.engine, provider=meta.provider))
        return results

    @staticmethod
    def _synthetic(check_cls: type[Check], status: Status, message: str) -> Finding:
        meta = check_cls.metadata
        return Finding(
            check_id=meta.id,
            status=status,
            severity=meta.severity,
            resource="",
            message=message,
            references=meta.references,
            remediation=meta.remediation,
            engine=meta.engine,
            provider=meta.provider,
        )


def _message(exc: BaseException) -> str:
    return str(exc) or type(exc).__name__
