from __future__ import annotations

import pytest

from secassess.core import (
    Check,
    DuplicateCheckError,
    Registry,
    Severity,
    UnknownCheckError,
    default_registry,
    register,
)
from tests.conftest import CheckFactory


def test_register_as_decorator(check_factory: CheckFactory) -> None:
    """REQ-0001-20"""
    registry = Registry()
    check_cls = check_factory("test.one")
    assert registry.register(check_cls) is check_cls
    assert "test.one" in registry
    assert registry.get("test.one") is check_cls
    assert len(registry) == 1


def test_register_rejects_duplicate_ids(check_factory: CheckFactory) -> None:
    """REQ-0001-20"""
    registry = Registry()
    registry.register(check_factory("test.dup"))
    with pytest.raises(DuplicateCheckError, match=r"test\.dup"):
        registry.register(check_factory("test.dup"))


def test_register_rejects_non_checks() -> None:
    """REQ-0001-21"""
    registry = Registry()

    class NotACheck:
        pass

    with pytest.raises(TypeError):
        registry.register(NotACheck)  # type: ignore[type-var]
    with pytest.raises(TypeError):
        registry.register(Check)
    with pytest.raises(TypeError):
        registry.register(object())  # type: ignore[type-var]


def test_register_rejects_check_without_metadata() -> None:
    """REQ-0001-21"""

    class NoMeta(Check):
        def run(self, context: object) -> list[object]:  # type: ignore[override]
            return []

    with pytest.raises(TypeError, match="metadata"):
        Registry().register(NoMeta)


def test_get_unknown_raises() -> None:
    """REQ-0001-22"""
    with pytest.raises(UnknownCheckError):
        Registry().get("nope.nope")


@pytest.fixture
def populated(check_factory: CheckFactory) -> Registry:
    registry = Registry()
    for check_id, provider, scope, severity in [
        ("gcp.iam.b", "gcp", "foundation", Severity.HIGH),
        ("gcp.iam.a", "gcp", "foundation", Severity.LOW),
        ("gke.cluster.x", "gcp", "gke", Severity.CRITICAL),
        ("github.repo.y", "github", "repo", Severity.MEDIUM),
    ]:
        registry.register(
            check_factory(check_id, provider=provider, scope=scope, severity=severity)
        )
    return registry


def _ids(checks: list[type[Check]]) -> list[str]:
    return [c.metadata.id for c in checks]


def test_select_all_sorted(populated: Registry) -> None:
    """REQ-0001-22"""
    assert _ids(populated.select()) == ["gcp.iam.a", "gcp.iam.b", "github.repo.y", "gke.cluster.x"]
    assert _ids(populated.all()) == _ids(populated.select())


def test_select_filters(populated: Registry) -> None:
    """REQ-0001-22"""
    assert _ids(populated.select(providers=["github"])) == ["github.repo.y"]
    assert _ids(populated.select(scopes=["gke", "repo"])) == ["github.repo.y", "gke.cluster.x"]
    assert _ids(populated.select(include=["gcp.iam.b", "gcp.iam.a"])) == ["gcp.iam.a", "gcp.iam.b"]
    assert _ids(populated.select(exclude=["gcp.iam.a"])) == [
        "gcp.iam.b",
        "github.repo.y",
        "gke.cluster.x",
    ]
    assert _ids(populated.select(min_severity=Severity.HIGH)) == ["gcp.iam.b", "gke.cluster.x"]
    assert _ids(
        populated.select(providers=["gcp"], scopes=["foundation"], min_severity=Severity.MEDIUM)
    ) == ["gcp.iam.b"]


def test_select_unknown_include_raises(populated: Registry) -> None:
    """REQ-0001-22"""
    with pytest.raises(UnknownCheckError, match=r"missing\.one"):
        populated.select(include=["gcp.iam.a", "missing.one"])


def test_default_registry_and_isolation(check_factory: CheckFactory) -> None:
    """REQ-0001-23"""
    assert isinstance(default_registry, Registry)
    assert register == default_registry.register
    isolated = Registry()
    isolated.register(check_factory("test.isolated"))
    assert "test.isolated" not in default_registry
    assert "test.isolated" not in Registry()
