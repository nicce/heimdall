from __future__ import annotations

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
    """REQ-0001-51"""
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


def test_command_required() -> None:
    """REQ-0001-51"""
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
