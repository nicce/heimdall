"""Engine selection and dynamic finding ids (spec 0010 core support)."""

from __future__ import annotations

from collections.abc import Iterable

from secassess.core import Check, CheckMetadata, Finding, Runner, ScanContext, Severity, Status
from secassess.core.registry import Registry


def _check(check_id: str, **kwargs: object) -> type[Check]:
    class Dynamic(Check):
        metadata = CheckMetadata(
            id=check_id,
            title="t",
            description="d",
            provider="gcp",
            scope="scan",
            severity=Severity.INFO,
            **kwargs,  # type: ignore[arg-type]
        )

        def run(self, context: ScanContext) -> Iterable[Finding]:
            yield self.passed("r", "ok")
            yield Finding(f"ext.{check_id}.x", Status.FAIL, Severity.LOW, "r", "ext")
            yield Finding("other.thing", Status.FAIL, Severity.LOW, "r", "wrong")

    return Dynamic


def test_registry_filters_by_engine_and_defaults_to_native() -> None:
    """REQ-0010-40"""
    registry = Registry()
    native = _check("a.native")
    prowler = _check("a.prowler", engine="prowler")
    registry.register(native)
    registry.register(prowler)
    assert native.metadata.engine == "native"
    assert registry.select(engines=["native"]) == [native]
    assert registry.select(engines=["prowler"]) == [prowler]
    assert registry.select() == [native, prowler]


def test_finding_prefix_allows_dynamic_ids_only_under_prefix() -> None:
    """REQ-0010-20"""
    check = _check("a.dyn", finding_prefix="ext.a.dyn")
    result = Runner().run([check], ScanContext())
    ids = [(f.check_id, f.status) for f in result.findings]
    assert ("a.dyn", Status.PASS) in ids
    assert ("ext.a.dyn.x", Status.FAIL) in ids
    assert ("a.dyn", Status.ERROR) in ids


def test_dynamic_checks_bypass_check_level_severity_filter() -> None:
    """REQ-0010-21"""
    registry = Registry()
    dynamic = _check("a.dyn", finding_prefix="ext.a.dyn")
    registry.register(dynamic)
    assert registry.select(min_severity=Severity.CRITICAL) == [dynamic]
