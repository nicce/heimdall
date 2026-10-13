from __future__ import annotations

import json

import pytest

from secassess import __version__
from secassess.cli import main
from secassess.core import Registry, Severity
from tests.conftest import CheckFactory


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0001-50"""
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"secassess {__version__}"


def test_checks_lists_sorted(
    check_factory: CheckFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0001-51, REQ-0008-10, REQ-0008-13."""
    registry = Registry()
    registry.register(check_factory("github.repo.b", provider="github", severity=Severity.LOW))
    registry.register(check_factory("gcp.iam.a", provider="gcp"))

    assert main(["checks"], registry=registry) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines == [
        "gcp.iam.a\tHIGH\tTitle for gcp.iam.a",
        "github.repo.b\tLOW\tTitle for github.repo.b",
    ]

    assert main(["checks", "--provider", "github"], registry=registry) == 0
    assert capsys.readouterr().out.splitlines() == ["github.repo.b\tLOW\tTitle for github.repo.b"]


def test_checks_uses_default_registry(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0001-51"""
    assert main(["checks"]) == 0
    capsys.readouterr()


def test_checks_json_is_complete_and_sorted(
    check_factory: CheckFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0008-11, REQ-0008-13."""
    registry = Registry()
    registry.register(check_factory("github.repo.b", provider="github", severity=Severity.LOW))
    registry.register(check_factory("gcp.iam.a", provider="gcp"))

    assert main(["checks", "--format", "json"], registry=registry) == 0
    catalog = json.loads(capsys.readouterr().out)
    assert [item["id"] for item in catalog] == ["gcp.iam.a", "github.repo.b"]
    assert catalog[0] == {
        "description": "A check used in tests",
        "engine": "native",
        "id": "gcp.iam.a",
        "provider": "gcp",
        "references": [
            {
                "control_id": "1.4",
                "framework": "CIS GCP",
                "url": "https://example.test/cis",
                "version": "5.0.0",
            }
        ],
        "remediation": "Fix it.",
        "scope": "unit",
        "severity": "HIGH",
        "title": "Title for gcp.iam.a",
    }


def test_checks_repeated_provider_filter(
    check_factory: CheckFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0008-12, REQ-0008-13."""
    registry = Registry()
    registry.register(check_factory("gcp.iam.a", provider="gcp"))
    registry.register(check_factory("gke.cluster.b", provider="gke"))
    registry.register(check_factory("github.repo.c", provider="github"))
    assert (
        main(
            ["checks", "--provider", "gcp", "--provider", "github", "--format", "json"],
            registry=registry,
        )
        == 0
    )
    assert [item["id"] for item in json.loads(capsys.readouterr().out)] == [
        "gcp.iam.a",
        "github.repo.c",
    ]


def test_checks_rejects_unknown_provider() -> None:
    """REQ-0008-12."""
    with pytest.raises(SystemExit) as exc:
        main(["checks", "--provider", "aws"])
    assert exc.value.code == 2


def test_command_required() -> None:
    """REQ-0001-51"""
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
