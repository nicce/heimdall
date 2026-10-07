"""Shared test helpers: dummy check factory and a sample scan result."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, datetime

import pytest

from secassess.core import (
    Check,
    CheckMetadata,
    Finding,
    Reference,
    Runner,
    ScanContext,
    ScanResult,
    Severity,
)

FIXED_TIME = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

RunFn = Callable[[Check, ScanContext], Iterable[Finding]]
CheckFactory = Callable[..., type[Check]]


def make_metadata(
    check_id: str = "test.example",
    *,
    provider: str = "test",
    scope: str = "unit",
    severity: Severity = Severity.HIGH,
) -> CheckMetadata:
    return CheckMetadata(
        id=check_id,
        title=f"Title for {check_id}",
        description="A check used in tests",
        provider=provider,
        scope=scope,
        severity=severity,
        references=(Reference("CIS GCP", "1.4", version="3.0.0", url="https://example.test/cis"),),
        remediation="Fix it.",
    )


@pytest.fixture
def check_factory() -> CheckFactory:
    def factory(
        check_id: str = "test.example",
        run: RunFn | None = None,
        **meta_kwargs: object,
    ) -> type[Check]:
        def default_run(self: Check, context: ScanContext) -> Iterable[Finding]:
            yield self.passed("res/1", "ok")

        return type(
            f"Check_{check_id.replace('.', '_')}",
            (Check,),
            {
                "metadata": make_metadata(check_id, **meta_kwargs),  # type: ignore[arg-type]
                "run": run or default_run,
            },
        )

    return factory


@pytest.fixture
def sample_result(check_factory: CheckFactory) -> ScanResult:
    def run(self: Check, context: ScanContext) -> Iterable[Finding]:
        yield self.passed("projects/good", "All good")
        yield self.failed(
            "projects/bad|pipe", "Line one\nline two", {"role": "roles/owner", "token": "abc"}
        )
        yield self.warn("projects/meh", "Borderline")

    medium = check_factory("test.medium", severity=Severity.MEDIUM)
    high = check_factory("test.high", run=run)
    return Runner(clock=lambda: FIXED_TIME).run([high, medium], ScanContext())
