from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path

import pytest

from secassess.cli import main
from secassess.core import Check, Finding, Registry, ScanContext, SkipCheck
from tests.conftest import CheckFactory
from tests.providers.gcp.fake import FakeGcpApi
from tests.providers.github.test_provider import FakeGithubApi


@pytest.mark.parametrize("provider", ["gcp", "gke", "github"])
@pytest.mark.parametrize("destination", ["default", "output", "inline"])
@pytest.mark.parametrize("fail_on", ["never", "INFO"])
def test_html_scan_destinations_and_exit_codes(
    *,
    provider: str,
    destination: str,
    fail_on: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    check_factory: CheckFactory,
) -> None:
    """REQ-0012-01: every provider, destination and finding-driven exit behavior."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    registry = Registry()

    def run(self: Check, context: ScanContext) -> Iterable[Finding]:
        yield self.failed("res/example", "A failing check")

    check_id = f"{provider}.example"
    registry.register(check_factory(check_id, run=run, provider=provider))
    scope = ["--org", "acme"] if provider == "github" else ["--project", "p1"]
    args = [
        "scan", provider, *scope, "--engine", "native", "--format", "html",
        "--fail-on", fail_on,
    ]  # fmt: skip
    target = tmp_path / "nested" / "report.html"
    if destination == "output":
        args += ["--output", str(target)]
    elif destination == "inline":
        args += ["--inline"]
    code = main(
        args,
        registry=registry,
        gcp_api_factory=lambda _: FakeGcpApi(),
        github_api_factory=lambda _: FakeGithubApi(),
    )
    captured = capsys.readouterr()
    assert code == (1 if fail_on == "INFO" else 0)
    assert "1 checks, 1 findings: PASS=0 FAIL=1" in captured.err
    if destination == "inline":
        output = captured.out
        assert not (tmp_path / ".reports").exists()
    else:
        assert captured.out == ""
        if destination == "default":
            reports = list((tmp_path / ".reports").glob(f"native-{provider}-*.html"))
            assert len(reports) == 1
            target = reports[0]
        output = target.read_text(encoding="utf-8")
        assert "Report written to " in captured.err
    assert output.startswith("<!DOCTYPE html>")
    assert check_id in output
    assert "A failing check" in output


@pytest.mark.parametrize("provider", ["gcp", "gke", "github"])
@pytest.mark.parametrize(
    ("filters", "prefix"),
    [
        ([], "all"),
        (["--engine", "native"], "native"),
        (["--engine", "prowler"], "prowler"),
        (["--engine", "analyzers"], "analyzers"),
        (["--engine", "native", "--engine", "prowler"], "all"),
        (["--engine", "all", "--check", "{provider}.native"], "native"),
        (["--check", "{provider}.native"], "native"),
        (["--exclude-check", "{provider}.analyzers"], "prowler"),
        (["--engine", "all", "--min-severity", "CRITICAL"], "none"),
    ],
)
def test_default_filename_uses_selected_engines(
    *,
    provider: str,
    filters: list[str],
    prefix: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    check_factory: CheckFactory,
) -> None:
    """REQ-0010-49: selected engines, not requested flags or finding ID prefixes."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    registry = Registry()

    def skipped(self: Check, context: ScanContext) -> Iterable[Finding]:
        raise SkipCheck("Engine unavailable")

    def error(self: Check, context: ScanContext) -> Iterable[Finding]:
        raise PermissionError("Permission denied")

    for engine, run in (("native", None), ("prowler", skipped), ("analyzers", error)):
        check = check_factory(f"{provider}.{engine}", run=run, provider=provider)
        check.metadata = replace(check.metadata, engine=engine)
        registry.register(check)
    scope = ["--org", "acme"] if provider == "github" else ["--project", "p1"]
    args = [
        "scan", provider, *scope, "--format", "html",
        *(value.format(provider=provider) for value in filters),
    ]  # fmt: skip
    assert (
        main(
            args,
            registry=registry,
            gcp_api_factory=lambda _: FakeGcpApi(),
            github_api_factory=lambda _: FakeGithubApi(),
        )
        == 0
    )
    reports = list((tmp_path / ".reports").iterdir())
    assert len(reports) == 1
    assert reports[0].name.startswith(f"{prefix}-{provider}-")
    assert reports[0].suffix == ".html"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"Report written to .reports/{reports[0].name}" in captured.err
