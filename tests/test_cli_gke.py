"""Tests for ``secassess scan gke``."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from secassess.cli import GcpApiFactory, main
from secassess.providers.gcp.api import GcpApi
from tests.providers.gcp.fake import FakeGcpApi
from tests.providers.gke.fake import gke_api, secure_cluster

CHECK = "gke.network.private_nodes_enabled"


def _factory(api: FakeGcpApi, seen: list[str | None] | None = None) -> GcpApiFactory:
    def factory(quota_project: str | None) -> GcpApi:
        if seen is not None:
            seen.append(quota_project)
        return api

    return factory


def _scan(api: FakeGcpApi, *args: str, seen: list[str | None] | None = None) -> int:
    return main(["scan", "gke", "--engine", "native", *args], gcp_api_factory=_factory(api, seen))


def test_scan_gke_inline_json(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0005-10, REQ-0005-12"""
    seen: list[str | None] = []
    assert (
        _scan(
            gke_api(),
            "--project",
            "p1",
            "--check",
            CHECK,
            "--format",
            "json",
            "--inline",
            "--quota-project",
            "billing",
            seen=seen,
        )
        == 0
    )
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["checks"] == [CHECK]
    assert report["findings"][0]["status"] == "PASS"
    assert seen == ["billing"]
    assert captured.err.startswith("1 checks, 1 findings:")


def test_cluster_target_filters_exact_location_and_name(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0005-11"""
    api = FakeGcpApi().set(
        "list_gke_clusters",
        "p1",
        value=[
            secure_cluster(name="same", location="europe-north1"),
            secure_cluster(name="same", location="us-central1"),
        ],
    )
    assert (
        _scan(
            api,
            "--project",
            "p1",
            "--cluster",
            "us-central1/same",
            "--check",
            CHECK,
            "--format",
            "json",
            "--inline",
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert [finding["resource"] for finding in report["findings"]] == [
        "projects/p1/locations/us-central1/clusters/same"
    ]


def test_unknown_cluster_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0005-11"""
    assert (
        _scan(
            gke_api(),
            "--project",
            "p1",
            "--cluster",
            "europe-north1/missing",
            "--check",
            CHECK,
        )
        == 2
    )
    assert "unknown cluster target" in capsys.readouterr().err


def test_default_output_is_timestamped(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0005-12"""
    monkeypatch.chdir(tmp_path)
    assert _scan(gke_api(), "--project", "p1", "--check", CHECK) == 0
    reports = list((tmp_path / ".reports").glob("report-gke-*.md"))
    assert len(reports) == 1
    assert CHECK in reports[0].read_text(encoding="utf-8")
    assert f"Report written to .reports/{reports[0].name}" in capsys.readouterr().err


def test_gke_requires_project_and_rejects_kubernetes_credentials() -> None:
    """REQ-0005-10, REQ-0005-13"""
    with pytest.raises(SystemExit) as exc:
        main(["scan", "gke"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        _scan(gke_api(), "--project", "p1", "--kubeconfig", "config")
    assert exc.value.code == 2


def test_gke_missing_extra_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0005-01, REQ-0005-13"""
    monkeypatch.setitem(sys.modules, "secassess.providers.gcp.discovery", None)
    assert main(["scan", "gke", "--project", "p1"]) == 2
    assert "pip install 'secassess[gcp]'" in capsys.readouterr().err


def test_gke_checks_list_without_gcp_extra_or_kubernetes_client() -> None:
    """REQ-0005-01, REQ-0005-03"""
    code = (
        "import sys;"
        "sys.modules['googleapiclient'] = None; sys.modules['google.auth'] = None;"
        "from secassess.cli import main;"
        "sys.exit(main(['checks', '--provider', 'gke', '--engine', 'native']))"
    )
    result = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    ids = [line.split("\t")[0] for line in result.stdout.splitlines()]
    assert len(ids) == 24
    assert "gke.network.private_nodes_enabled" in ids
