from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from secassess.core import (
    Check,
    Finding,
    Runner,
    ScanContext,
    ScanResult,
    Severity,
    SkipCheck,
    Status,
)
from tests.conftest import FIXED_TIME, CheckFactory


def test_run_collects_findings_and_timing(check_factory: CheckFactory) -> None:
    """REQ-0001-30"""
    times = iter([FIXED_TIME, FIXED_TIME + timedelta(seconds=5)])
    result = Runner(clock=lambda: next(times)).run(
        [check_factory("test.b"), check_factory("test.a")], ScanContext()
    )
    assert result.started_at == FIXED_TIME
    assert result.finished_at == FIXED_TIME + timedelta(seconds=5)
    assert list(result.checks) == ["test.a", "test.b"]
    assert [f.check_id for f in result.findings] == ["test.a", "test.b"]
    assert all(f.status is Status.PASS for f in result.findings)


def test_default_clock_is_utc_aware(check_factory: CheckFactory) -> None:
    """REQ-0001-30"""
    result = Runner().run([check_factory()], ScanContext())
    assert result.started_at.tzinfo is not None
    assert result.started_at.utcoffset() == timedelta(0)
    assert result.finished_at >= result.started_at
    assert datetime.now(UTC) >= result.finished_at


def test_exception_becomes_error_finding(check_factory: CheckFactory) -> None:
    """REQ-0001-31"""

    def boom(self: Check, context: ScanContext) -> Iterable[Finding]:
        raise RuntimeError("api exploded")

    result = Runner().run([check_factory("test.boom", run=boom), check_factory()], ScanContext())
    by_id = {f.check_id: f for f in result.findings}
    error = by_id["test.boom"]
    assert error.status is Status.ERROR
    assert "RuntimeError" in error.message
    assert "api exploded" in error.message
    assert "Traceback" not in error.message
    assert by_id["test.example"].status is Status.PASS


def test_exception_mid_iteration_becomes_error(check_factory: CheckFactory) -> None:
    """REQ-0001-31"""

    def partial(self: Check, context: ScanContext) -> Iterable[Finding]:
        yield self.passed("r", "ok")
        raise PermissionError("403 forbidden")

    result = Runner().run([check_factory(run=partial)], ScanContext())
    assert [f.status for f in result.findings] == [Status.ERROR]
    assert "PermissionError: 403 forbidden" in result.findings[0].message


def test_skip_check_becomes_skipped(check_factory: CheckFactory) -> None:
    """REQ-0001-32"""

    def skip(self: Check, context: ScanContext) -> Iterable[Finding]:
        raise SkipCheck("API not enabled")

    result = Runner().run([check_factory(run=skip)], ScanContext())
    assert [(f.status, f.message) for f in result.findings] == [(Status.SKIPPED, "API not enabled")]


def test_missing_client_becomes_skipped(check_factory: CheckFactory) -> None:
    """REQ-0001-32"""

    def needs_client(self: Check, context: ScanContext) -> Iterable[Finding]:
        context.client("iam")
        return []

    result = Runner().run([check_factory(run=needs_client)], ScanContext())
    assert result.findings[0].status is Status.SKIPPED
    assert "'iam'" in result.findings[0].message


def test_no_findings_becomes_skipped(check_factory: CheckFactory) -> None:
    """REQ-0001-33"""

    def nothing(self: Check, context: ScanContext) -> Iterable[Finding]:
        return []

    result = Runner().run([check_factory(run=nothing)], ScanContext())
    assert len(result.findings) == 1
    assert result.findings[0].status is Status.SKIPPED
    assert "No resources" in result.findings[0].message


def test_wrong_check_id_is_contract_violation(check_factory: CheckFactory) -> None:
    """REQ-0001-34"""

    def wrong(self: Check, context: ScanContext) -> Iterable[Finding]:
        yield self.passed("r", "ok")
        yield Finding("other.check", Status.PASS, Severity.LOW, "r", "spoofed")
        yield "not a finding"  # type: ignore[misc]

    result = Runner().run([check_factory("test.wrong", run=wrong)], ScanContext())
    statuses = sorted(f.status.value for f in result.findings)
    assert statuses == ["ERROR", "ERROR", "PASS"]
    assert all(f.check_id == "test.wrong" for f in result.findings)
    messages = " ".join(f.message for f in result.findings)
    assert "other.check" in messages
    assert "str" in messages


def test_findings_order_is_deterministic(check_factory: CheckFactory) -> None:
    """REQ-0001-35"""

    def many(self: Check, context: ScanContext) -> Iterable[Finding]:
        yield self.failed("b", "x")
        yield self.passed("b", "x")
        yield self.passed("a", "x")

    result = Runner().run(
        [check_factory("test.z", run=many), check_factory("test.y", run=many)], ScanContext()
    )
    assert [(f.check_id, f.resource, f.status) for f in result.findings] == [
        ("test.y", "b", Status.FAIL),
        ("test.z", "b", Status.FAIL),
        ("test.y", "a", Status.PASS),
        ("test.y", "b", Status.PASS),
        ("test.z", "a", Status.PASS),
        ("test.z", "b", Status.PASS),
    ]


def test_findings_ordered_by_status_then_severity(check_factory: CheckFactory) -> None:
    """REQ-0001-35"""

    def mixed(self: Check, context: ScanContext) -> Iterable[Finding]:
        yield self.passed("p", "x")
        yield self.manual("m", "x")
        yield self.warn("w", "x")
        yield self.failed("f", "x")

    checks = [
        check_factory("test.low", severity=Severity.LOW, run=mixed),
        check_factory("test.critical", severity=Severity.CRITICAL, run=mixed),
        check_factory("test.medium", severity=Severity.MEDIUM, run=mixed),
        check_factory("test.skip", severity=Severity.CRITICAL, run=lambda self, ctx: iter(())),
        check_factory("test.boom", severity=Severity.INFO, run=_raise),
    ]
    result = Runner().run(checks, ScanContext())
    assert [(f.status, f.check_id) for f in result.findings] == [
        (Status.FAIL, "test.critical"),
        (Status.FAIL, "test.medium"),
        (Status.FAIL, "test.low"),
        (Status.WARN, "test.critical"),
        (Status.WARN, "test.medium"),
        (Status.WARN, "test.low"),
        (Status.ERROR, "test.boom"),
        (Status.MANUAL, "test.critical"),
        (Status.MANUAL, "test.medium"),
        (Status.MANUAL, "test.low"),
        (Status.SKIPPED, "test.skip"),
        (Status.PASS, "test.critical"),
        (Status.PASS, "test.medium"),
        (Status.PASS, "test.low"),
    ]


def _raise(self: Check, context: ScanContext) -> Iterable[Finding]:
    raise RuntimeError("boom")


@pytest.mark.parametrize("engine", ["native", "prowler", "analyzers", "custom"])
@pytest.mark.parametrize(
    "outcome", ["helper", "direct", "dynamic", "error", "skip", "empty", "invalid"]
)
def test_engine_attribution_uses_executing_check(
    engine: str, outcome: str, check_factory: CheckFactory
) -> None:
    """REQ-0015-01: metadata is authoritative, including dynamic and synthetic outcomes."""

    def run(self: Check, context: ScanContext) -> Iterable[Finding]:
        if outcome == "error":
            raise PermissionError("denied")
        if outcome == "skip":
            raise SkipCheck("unavailable")
        if outcome == "empty":
            return
        if outcome == "helper":
            finding = self.failed("resource", "failure")
            assert finding.engine == engine
            yield finding
        else:
            check_id = {
                "direct": "test.example",
                "dynamic": "other.rules.example",
                "invalid": "wrong.check",
            }[outcome]
            yield Finding(
                check_id,
                Status.FAIL,
                Severity.HIGH,
                "resource",
                "failure",
                evidence={"engine": "misleading"},
                engine="misleading",
            )

    check = check_factory(run=run)
    check.metadata = replace(check.metadata, engine=engine, finding_prefix="other.rules")
    result = Runner().run([check], ScanContext())
    assert len(result.findings) == 1
    assert result.findings[0].engine == engine
    expected = {
        "error": Status.ERROR,
        "skip": Status.SKIPPED,
        "empty": Status.SKIPPED,
        "invalid": Status.ERROR,
    }.get(outcome, Status.FAIL)
    assert result.findings[0].status is expected


def test_summary_counts_every_status(sample_result: ScanResult) -> None:
    """REQ-0001-36"""
    summary = sample_result.summary()
    assert set(summary) == set(Status)
    assert summary[Status.PASS] == 2
    assert summary[Status.FAIL] == 1
    assert summary[Status.WARN] == 1
    assert summary[Status.ERROR] == 0


@pytest.mark.parametrize(
    ("min_severity", "expected"),
    [
        (Severity.INFO, True),
        (Severity.HIGH, True),
        (Severity.CRITICAL, False),
    ],
)
def test_has_failures(sample_result: ScanResult, min_severity: Severity, expected: bool) -> None:
    """REQ-0001-36"""
    assert sample_result.has_failures(min_severity) is expected


def test_has_failures_false_without_fail() -> None:
    """REQ-0001-36"""
    result = ScanResult(started_at=FIXED_TIME, finished_at=FIXED_TIME)
    assert result.has_failures() is False
