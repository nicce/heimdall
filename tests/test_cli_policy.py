from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

import pytest

from secassess.cli import main
from secassess.core import Check, Finding, Registry, ScanContext
from tests.conftest import CheckFactory
from tests.providers.gcp.fake import FakeGcpApi
from tests.providers.github.test_provider import FakeGithubApi


@pytest.mark.parametrize("provider", ["gcp", "gke", "github"])
@pytest.mark.parametrize("decision", [None, "PASS", "FAIL"])
@pytest.mark.parametrize("fmt", ["json", "html", "markdown", "csv", "sarif"])
def test_policy_assessment_drives_all_providers_formats_and_exit_codes(
    *,
    provider: str,
    decision: str | None,
    fmt: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    check_factory: CheckFactory,
) -> None:
    """REQ-0013-01, REQ-0013-07: one policy path for every provider, reporter and exit."""
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    registry = Registry()

    def run(self: Check, context: ScanContext) -> Iterable[Finding]:
        yield self.failed("res/one", "A failing scanner check")

    check_id = f"{provider}.example"
    registry.register(check_factory(check_id, run=run, provider=provider))
    path = tmp_path / "assessment.toml"
    source = '[[references]]\nframework = "iso27001"\nversion = "2022"\n'
    if decision:
        source += (
            f'[[decisions]]\ncheck_id = "{check_id}"\nresource = "res/one"\n'
            f'status = "{decision}"\nreason = "Manual review decision"\n'
        )
    path.write_text(source, encoding="utf-8")
    scope = ["--org", "acme"] if provider == "github" else ["--project", "p1"]
    code = main(
        ["scan", provider, *scope, "--engine", "native", "--format", fmt, "--inline",
         "--policy", str(path), "--fail-on", "INFO"],
        registry=registry,
        gcp_api_factory=lambda _: FakeGcpApi(),
        github_api_factory=lambda _: FakeGithubApi(),
    )  # fmt: skip
    captured = capsys.readouterr()
    assert code == (1 if decision == "FAIL" else 0)
    assert check_id in captured.out
    assert f"{decision or 'MANUAL'}=1" in captured.err
    assert "FAIL" in captured.out  # retained original outcome, even after assessed PASS/MANUAL
    if fmt == "json":
        finding = json.loads(captured.out)["findings"][0]
        assert finding["status"] == (decision or "MANUAL")
        assert finding["assessment"]["original_status"] == "FAIL"
        if decision:
            assert finding["assessment"]["reason"] == "Manual review decision"


@pytest.mark.parametrize(
    "source",
    [None, "not valid toml!", '[[references]]\nframework = "iso27001"\nversion = 2022', ""],
)
def test_invalid_policy_fails_before_cloud_client_setup(
    source: str | None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0013-01: malformed/unreadable files cannot result in a successful scan."""
    path = tmp_path / "bad.toml"
    if source is not None:
        path.write_text(source, encoding="utf-8")
    calls: list[str | None] = []

    def factory(project: str | None) -> FakeGcpApi:
        calls.append(project)
        return FakeGcpApi()

    assert (
        main(
            ["scan", "gcp", "--project", "p1", "--policy", str(path), "--inline"],
            gcp_api_factory=factory,
        )
        == 2
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "could not load assessment policy" in captured.err
    assert calls == []


def test_policy_runtime_conflict_reports_error_without_writing_a_report(
    *,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    check_factory: CheckFactory,
) -> None:
    """REQ-0013-05: a configured review cannot convert execution errors to passing results."""
    registry = Registry()

    def run(self: Check, context: ScanContext) -> Iterable[Finding]:
        yield self.failed("res/one", "Partial result before failure")
        raise PermissionError("permission denied")

    registry.register(check_factory("gcp.example", run=run, provider="gcp"))
    path = tmp_path / "policy.toml"
    path.write_text(
        '[[references]]\nframework = "iso27001"\n'
        '[[decisions]]\ncheck_id = "gcp.example"\nstatus = "PASS"\nreason = "Reviewed"\n',
        encoding="utf-8",
    )
    target = tmp_path / "must-not-exist.html"
    code = main(
        ["scan", "gcp", "--project", "p1", "--policy", str(path), "--engine", "native",
         "--format", "html", "--output", str(target)],
        registry=registry,
        gcp_api_factory=lambda _: FakeGcpApi(),
    )  # fmt: skip
    assert code == 2
    assert not target.exists()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "only pending MANUAL" in captured.err
    assert "Report written" not in captured.err
