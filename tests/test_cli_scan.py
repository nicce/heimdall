"""Tests for ``secassess scan gcp`` (REQ-0003-4x) using an injected fake API."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from secassess.cli import GcpApiFactory, main
from secassess.providers.gcp.api import GcpApi
from tests.providers.gcp.fake import FakeGcpApi, api_with_projects

CHECK = "gcp.network.no_default_network"


def _api(default_network: bool = True) -> FakeGcpApi:
    api = api_with_projects("p1", "p2")
    api.set("list_networks", "p1", value=[{"name": "default" if default_network else "prod"}])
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
        ("projects/p1", "FAIL"),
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
    monkeypatch.setattr("secassess.cli.datetime", FrozenDatetime)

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


def test_monitoring_project_is_passed_to_environment(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0004-01, REQ-0004-02"""
    api = api_with_projects("p1")
    metric = "sql-changes"
    api.set(
        "list_log_metrics",
        "central",
        value=[{"name": metric, "filter": 'protoPayload.methodName="cloudsql.instances.update"'}],
    )
    api.set(
        "list_alert_policies",
        "central",
        value=[
            {
                "name": "projects/central/alertPolicies/1",
                "conditions": [
                    {
                        "conditionThreshold": {
                            "filter": f'metric.type="logging.googleapis.com/user/{metric}"'
                        }
                    }
                ],
                "notificationChannels": ["projects/central/notificationChannels/1"],
            }
        ],
    )
    args = ["--project", "p1", "--check", "gcp.monitoring.alert_sql_config_changes"]
    assert _scan(api, *args, "--format", "json", "--inline") == 0
    assert json.loads(capsys.readouterr().out)["findings"][0]["status"] == "FAIL"

    assert _scan(api, *args, "--monitoring-project", "central", "--format", "json", "--inline") == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"][0]["status"] == "PASS"
    assert report["findings"][0]["evidence"]["project"] == "central"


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
    monkeypatch.setitem(sys.modules, "secassess.providers.gcp.discovery", None)
    assert main(["scan", "gcp", "--project", "p1"]) == 2
    assert "pip install 'secassess[gcp]'" in capsys.readouterr().err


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
        "from secassess.cli import main;"
        "sys.exit(main(['checks', '--provider', 'gcp', '--engine', 'native']))"
    )
    result = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    ids = [line.split("\t")[0] for line in result.stdout.splitlines()]
    assert len(ids) == 74
    assert "gcp.iam.no_user_managed_sa_keys" in ids
