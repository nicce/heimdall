"""REQ-0010-03, REQ-0010-14, REQ-0010-40..43 with a stub prowler executable."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

import pytest

from heimdall.cli import main
from heimdall.core import ScanContext
from heimdall.engines import resolve_engines
from heimdall.engines.prowler.checks import ProwlerGithubScan
from tests.engines.test_prowler_parser import record
from tests.providers.gcp.fake import api_with_projects
from tests.providers.gke.fake import gke_api

STUB = """
import json, os, sys
args = sys.argv[1:]
if args == ["--version"]:
    print("Prowler {version}")
    sys.exit(0)
out = args[args.index("--output-directory") + 1]
log = os.environ.get("STUB_LOG")
records = {records!r}
with open(os.path.join(out, "out.ocsf.json"), "w") as handle:
    json.dump(records, handle)
with open({log!r}, "a") as handle:
    handle.write(json.dumps(args[:args.index("--output-formats")]) + "\\n")
sys.exit(3)
"""


def stub(tmp_path: Path, records: list[dict[str, object]], version: str = "5.44.0") -> list[str]:
    log = tmp_path / "calls.log"
    script = tmp_path / "prowler-stub"
    script.write_text(
        f"#!{sys.executable}\n" + STUB.format(version=version, records=records, log=str(log)),
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return [str(script), str(log)]


def calls(log: str) -> list[list[str]]:
    path = Path(log)
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def findings(capsys: pytest.CaptureFixture[str]) -> list[dict[str, object]]:
    return json.loads(capsys.readouterr().out)["findings"]  # type: ignore[no-any-return]


def test_resolve_engines_default_and_all() -> None:
    """REQ-0010-40"""
    assert resolve_engines(None) == ["prowler", "analyzers", "trivy"]
    assert resolve_engines(["native", "native"]) == ["native"]
    assert resolve_engines(["native", "all"]) is None
    assert resolve_engines(None, explicit_checks=True) is None


def test_scan_gcp_defaults_to_prowler(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0010-14, REQ-0010-20, REQ-0010-40"""
    path, log = stub(tmp_path, [record()])
    code = main(
        ["scan", "gcp", "--project", "p1", "--project", "p2", "--prowler-path", path,
         "--format", "json", "--inline"],
        gcp_api_factory=lambda _quota: api_with_projects("p1", "p2"),
    )  # fmt: skip
    result = findings(capsys)
    assert code == 0
    assert [f["check_id"] for f in result] == ["prowler.gcp.cloudstorage_bucket_public_access"]
    assert calls(log) == [["gcp", "--project-id", "p1", "p2"]]


def test_scan_gcp_all_engines_runs_native_and_prowler(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0010-40"""
    path, _log = stub(tmp_path, [record()])
    main(
        ["scan", "gcp", "--project", "p1", "--engine", "all", "--prowler-path", path,
         "--check", "gcp.network.no_default_network", "--check", "prowler.gcp.scan",
         "--format", "json", "--inline"],
        gcp_api_factory=lambda _quota: api_with_projects("p1"),
    )  # fmt: skip
    report_findings = findings(capsys)
    ids = {str(f["check_id"]) for f in report_findings}
    assert "gcp.network.no_default_network" in ids
    assert "prowler.gcp.cloudstorage_bucket_public_access" in ids
    assert {f["engine"] for f in report_findings} == {"native", "prowler"}  # REQ-0015-01


def test_explicit_check_without_engine_searches_all_engines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0010-40"""
    code = main(
        ["scan", "gcp", "--project", "p1", "--check", "gcp.network.no_default_network",
         "--format", "json", "--inline"],
        gcp_api_factory=lambda _quota: api_with_projects("p1"),
    )  # fmt: skip
    assert code == 0
    assert {str(f["check_id"]) for f in findings(capsys)} == {"gcp.network.no_default_network"}


def test_missing_prowler_is_skipped_not_native_fallback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0010-03, REQ-0010-43"""
    main(
        ["scan", "gcp", "--project", "p1", "--prowler-path", str(tmp_path / "nope"),
         "--format", "json", "--inline"],
        gcp_api_factory=lambda _quota: api_with_projects("p1"),
    )  # fmt: skip
    result = findings(capsys)
    assert [(f["check_id"], f["status"]) for f in result] == [("prowler.gcp.scan", "SKIPPED")]


def test_untested_version_warns_and_min_severity_applies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0010-04, REQ-0010-21"""
    path, _log = stub(tmp_path, [record(severity="Low")], version="6.0.0")
    main(
        ["scan", "gcp", "--project", "p1", "--prowler-path", path, "--min-severity", "HIGH",
         "--format", "json", "--inline"],
        gcp_api_factory=lambda _quota: api_with_projects("p1"),
    )  # fmt: skip
    result = findings(capsys)
    assert [f["status"] for f in result] == ["WARN"]
    assert "not the tested version" in str(result[0]["message"])


@pytest.fixture(autouse=True)
def _isolated_kubeconfig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "no-kubeconfig"))


def test_scan_gke_runs_cluster_service_and_filters_clusters(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0010-14, REQ-0010-41"""
    mine = record(resources=[{"uid": "u1", "name": "c1", "region": "europe-north1"}])
    other = record(resources=[{"uid": "u2", "name": "c2", "region": "europe-north1"}])
    path, log = stub(tmp_path, [mine, other])
    main(
        ["scan", "gke", "--project", "p1", "--prowler-path", path, "--format", "json",
         "--inline"],
        gcp_api_factory=lambda _quota: gke_api(),
    )  # fmt: skip
    result = findings(capsys)
    assert calls(log) == [["gcp", "--service", "gke", "--project-id", "p1"]]
    assert {(f["check_id"], f["status"]) for f in result} >= {
        ("prowler.gke.in_cluster_scan", "SKIPPED")
    }
    assert len([f for f in result if f["status"] == "FAIL"]) == 2


def test_scan_gke_in_cluster_uses_kube_contexts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0010-41"""
    path, log = stub(tmp_path, [record(unmapped={"provider": "kubernetes"}, cloud=None)])
    main(
        ["scan", "gke", "--project", "p1", "--kube-context", "ctx-a", "--kube-context", "ctx-b",
         "--prowler-path", path, "--check", "prowler.gke.in_cluster_scan",
         "--format", "json", "--inline"],
        gcp_api_factory=lambda _quota: gke_api(),
    )  # fmt: skip
    result = findings(capsys)
    assert [c[:3] for c in calls(log)] == [
        ["kubernetes", "--context", "ctx-a"],
        ["kubernetes", "--context", "ctx-b"],
    ]
    assert {f["check_id"] for f in result} == {
        "prowler.kubernetes.cloudstorage_bucket_public_access"
    }


def test_checks_lists_prowler_without_prowler_installed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0010-42"""
    assert main(["checks", "--engine", "prowler"]) == 0
    ids = [line.split("\t")[0] for line in capsys.readouterr().out.splitlines()]
    assert ids == [
        "prowler.gcp.scan",
        "prowler.github.scan",
        "prowler.gke.cluster_scan",
        "prowler.gke.in_cluster_scan",
    ]


def test_github_scan_builds_read_only_scope_arguments() -> None:
    """REQ-0010-60"""
    context = ScanContext(targets={"org": "acme", "repositories": ["acme/a", "acme/b"]})
    [invocation] = ProwlerGithubScan().invocations(context)
    assert invocation.provider == "github"
    assert list(invocation.arguments) == [
        "--no-github-actions",
        "--organization",
        "acme",
        "--repository",
        "acme/a",
        "acme/b",
    ]
    assert "--personal-access-token" not in invocation.arguments


def test_no_in_cluster_drops_the_check(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0010-48"""
    path, _log = stub(tmp_path, [record()])
    main(
        ["scan", "gke", "--project", "p1", "--no-in-cluster", "--prowler-path", path,
         "--format", "json", "--inline"],
        gcp_api_factory=lambda _quota: gke_api(),
    )  # fmt: skip
    assert "prowler.gke.in_cluster_scan" not in {f["check_id"] for f in findings(capsys)}
