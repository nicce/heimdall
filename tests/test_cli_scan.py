"""Tests for ``heimdall scan gcp`` (REQ-0003-4x) using an injected fake API."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest

from heimdall.cli import GcpApiFactory, main
from heimdall.core.runner import ScanResult
from heimdall.core.security_analysis import SecurityAnalysisResult
from heimdall.providers.gcp.api import GcpApi
from heimdall.security_analysis import analyze_result
from tests.providers.gcp.fake import FakeGcpApi, api_with_projects

CHECK = "gcp.network.ssl_policy_strong"


def _api(unprotected: bool = True) -> FakeGcpApi:
    api = api_with_projects("p1", "p2")
    if unprotected:
        api.set(
            "list_target_https_proxies",
            "p1",
            value=[{"selfLink": "projects/p1/global/targetHttpsProxies/proxy"}],
        )
    return api


def _factory(api: FakeGcpApi, seen: list[str | None] | None = None) -> GcpApiFactory:
    def factory(quota_project: str | None) -> GcpApi:
        if seen is not None:
            seen.append(quota_project)
        return api

    return factory


def _scan(api: FakeGcpApi, *args: str, seen: list[str | None] | None = None) -> int:
    return main(["scan", "gcp", "--engine", "native", *args], gcp_api_factory=_factory(api, seen))


def test_scan_json_with_fail_on(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0003-40, REQ-0003-41"""
    seen: list[str | None] = []
    code = _scan(
        _api(),
        "--project", "p1", "--project", "p2", "--check", CHECK,
        "--format", "json", "--inline", "--fail-on", "MEDIUM", "--quota-project", "billing",
        seen=seen,
    )  # fmt: skip
    out, err = capsys.readouterr()
    assert code == 1
    assert seen == ["billing"]
    report = json.loads(out)
    assert [(f["resource"], f["status"]) for f in report["findings"]] == [
        ("projects/p1/global/targetHttpsProxies/proxy", "FAIL"),
        ("projects/p2", "PASS"),
    ]
    assert err.strip() == ("1 checks, 2 findings: PASS=1 FAIL=1 WARN=0 ERROR=0 SKIPPED=0 MANUAL=0")


def test_fail_on_threshold_and_default_never(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0003-41"""
    assert _scan(_api(), "--project", "p1", "--check", CHECK, "--inline", "--fail-on", "HIGH") == 0
    assert _scan(_api(), "--project", "p1", "--check", CHECK, "--inline") == 0
    assert (
        _scan(_api(False), "--project", "p1", "--check", CHECK, "--inline", "--fail-on", "INFO")
        == 0
    )
    assert "# " in capsys.readouterr().out  # markdown is the default format


def test_security_analysis_is_opt_in_and_does_not_change_finding_exit_status(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-01, 09, 13."""
    monkeypatch.delenv("HEIMDALL_ANALYSIS_ENDPOINT", raising=False)
    monkeypatch.delenv("HEIMDALL_ANALYSIS_MODEL", raising=False)
    code = _scan(
        _api(),
        "--project",
        "p1",
        "--check",
        CHECK,
        "--security-analysis",
        "--format",
        "json",
        "--inline",
        "--fail-on",
        "MEDIUM",
    )
    out, _ = capsys.readouterr()
    report = json.loads(out)

    assert code == 1
    assert report["security_analysis"]["status"] == "unavailable"
    assert report["security_analysis"]["review_status"] == "unreviewed"
    assert report["findings"][0]["source_ref"] == "F00001"
    assert report["security_analysis"]["coverage_notes"][0]["category"] == "coverage_unavailable"


def test_analysis_options_require_opt_in() -> None:
    """REQ-0021-01."""
    with pytest.raises(SystemExit) as exc:
        main(["scan", "gcp", "--project", "p1", "--analysis-model", "local-model"])
    assert exc.value.code == 2


def test_analysis_failure_is_reported_without_changing_finding_exit_status(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-09, 13."""
    monkeypatch.setenv("HEIMDALL_ANALYSIS_ENDPOINT", "http://127.0.0.1:1234/chat")
    monkeypatch.setenv("HEIMDALL_ANALYSIS_MODEL", "local-model")

    def fail_request(endpoint: str, payload: dict[str, object]) -> dict[str, object]:
        raise OSError("local model unavailable")

    monkeypatch.setattr("heimdall.security_analysis._post_json", fail_request)
    code = _scan(
        _api(),
        "--project",
        "p1",
        "--check",
        CHECK,
        "--security-analysis",
        "--format",
        "json",
        "--inline",
        "--fail-on",
        "MEDIUM",
    )
    out, _ = capsys.readouterr()

    assert code == 1
    assert json.loads(out)["security_analysis"]["status"] == "error"


@pytest.mark.parametrize("provider", ["gcp", "all"])
@pytest.mark.parametrize("flags", [(True, False), (True, True), (False, False)])
def test_security_analysis_progress_is_opt_in(
    provider: str,
    flags: tuple[bool, bool],
    sample_result: ScanResult,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-0021-14: show the analysis stage only while opted in and progress is enabled."""
    enabled, no_progress = flags

    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    stderr = Tty()
    monkeypatch.setattr(sys, "stderr", stderr)
    monkeypatch.delenv("HEIMDALL_ANALYSIS_ENDPOINT", raising=False)
    monkeypatch.delenv("HEIMDALL_ANALYSIS_MODEL", raising=False)
    monkeypatch.setattr("heimdall.cli.run_assessment", lambda *args: sample_result)
    during_analysis: list[str] = []

    def analyze(
        result: ScanResult, endpoint: str | None, model: str | None
    ) -> SecurityAnalysisResult:
        time.sleep(0.25)
        during_analysis.append(stderr.getvalue())
        return analyze_result(result, endpoint, model)

    monkeypatch.setattr("heimdall.cli.analyze_result", analyze)
    args = [
        "scan",
        provider,
        "--project",
        "p1",
        "--engine",
        "native",
        "--check",
        CHECK,
        "--format",
        "json",
        "--inline",
    ]
    if enabled:
        args.append("--security-analysis")
    if no_progress:
        args.append("--no-progress")

    assert main(args, gcp_api_factory=_factory(_api())) == 0
    report = json.loads(capsys.readouterr().out)
    assert ("security_analysis" in report) is enabled
    if enabled:
        assert len(during_analysis) == 1
        assert ("Security analysis (local model)" in during_analysis[0]) is not no_progress
    else:
        assert not during_analysis
    if not enabled or no_progress:
        assert "Security analysis (local model)" not in stderr.getvalue()


@pytest.mark.parametrize("fmt", ["json", "markdown", "csv", "sarif"])
def test_explicit_output_file(tmp_path: Path, fmt: str, capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0003-40"""
    target = tmp_path / "nested" / f"report.{fmt}"
    assert (
        _scan(_api(), "--project", "p1", "--check", CHECK, "--format", fmt, "--output", str(target))
        == 0
    )
    assert capsys.readouterr().out == ""
    assert CHECK in target.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("fmt", "extension"),
    [("json", "json"), ("markdown", "md"), ("csv", "csv"), ("sarif", "sarif")],
)
def test_default_timestamped_output_file(
    tmp_path: Path,
    fmt: str,
    extension: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0003-40"""

    class FrozenDatetime:
        @classmethod
        def now(cls) -> datetime:
            return datetime(2026, 10, 8, 9, 4, 42).astimezone()

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("heimdall.cli.datetime", FrozenDatetime)

    assert _scan(_api(), "--project", "p1", "--check", CHECK, "--format", fmt) == 0

    output = Path(".reports", f"native-gcp-261008-090442.{extension}")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"Report written to {output}\n")
    assert CHECK in output.read_text(encoding="utf-8")


def test_scope_filters_and_org_options(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0003-40"""
    api = FakeGcpApi()
    api.set("list_projects", "organizations/9", value=[{"projectId": "p-a", "name": "projects/1"}])
    api.set("list_projects", "folders/5", value=[{"projectId": "p-f", "name": "projects/2"}])
    api.set("get_folder", "folders/5", value={"parent": "organizations/9"})
    api.set(
        "get_iam_policy",
        "projects/p-a",
        value={"bindings": [{"role": "roles/viewer", "members": ["user:x@partner.org"]}]},
    )
    code = _scan(
        api, "--org", "9", "--allowed-domain", "example.com", "--exclude-project", "zz-*",
        "--check", "gcp.iam.no_consumer_accounts", "--format", "json", "--inline",
    )  # fmt: skip
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert code == 0
    assert {(f["resource"], f["status"]) for f in findings} == {
        ("organizations/9", "PASS"),
        ("projects/p-a", "FAIL"),
    }

    assert (
        _scan(
            api,
            "--folder",
            "5",
            "--exclude-check",
            CHECK,
            "--min-severity",
            "HIGH",
            "--format",
            "json",
            "--inline",
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert CHECK not in report["checks"]
    assert report["checks"]
    assert all(f["severity"] == "HIGH" for f in report["findings"])
    assert any(f["resource"] == "projects/p-f" for f in report["findings"])


@pytest.mark.parametrize("provider", ["gcp", "all"])
def test_retired_monitoring_project_is_rejected(provider: str) -> None:
    """REQ-0019-03: removed options must not be silently accepted."""
    with pytest.raises(SystemExit) as exc:
        main(["scan", provider, "--project", "p1", "--monitoring-project", "central"])
    assert exc.value.code == 2


def test_usage_errors(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0003-40, REQ-0003-41"""
    assert _scan(_api(), "--check", CHECK) == 2
    assert "--org, --folder or --project" in capsys.readouterr().err
    assert _scan(_api(), "--project", "p1", "--check", "gcp.nope") == 2
    assert "gcp.nope" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        _scan(_api(), "--project", "p1", "--fail-on", "SOMETIMES")
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        _scan(_api(), "--project", "p1", "--output", "report.md", "--inline")
    assert exc.value.code == 2


def test_missing_extra_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0003-42"""
    monkeypatch.setitem(sys.modules, "heimdall.providers.gcp.discovery", None)
    assert main(["scan", "gcp", "--project", "p1"]) == 2
    assert "pip install heimdall-sec" in capsys.readouterr().err


def test_credential_errors_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0003-44"""

    def factory(quota_project: str | None) -> GcpApi:
        raise RuntimeError("Your default credentials were not found")

    assert main(["scan", "gcp", "--project", "p1"], gcp_api_factory=factory) == 2
    assert "default credentials were not found" in capsys.readouterr().err


def test_no_credential_options() -> None:
    """REQ-0003-44"""
    with pytest.raises(SystemExit):
        main(["scan", "gcp", "--project", "p1", "--credentials", "key.json"])


def test_checks_lists_gcp_without_extra() -> None:
    """REQ-0003-43"""
    code = (
        "import sys;"
        "sys.modules['googleapiclient'] = None; sys.modules['google.auth'] = None;"
        "from heimdall.cli import main;"
        "sys.exit(main(['checks', '--provider', 'gcp', '--engine', 'native']))"
    )
    result = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    ids = [line.split("\t")[0] for line in result.stdout.splitlines()]
    assert len(ids) == 9
    assert "gcp.iam.no_consumer_accounts" in ids
