"""Tests for Trivy checks, workload export and CLI options (spec 0018)."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

from heimdall.cli import main
from heimdall.core import Runner, ScanContext
from heimdall.core.models import Severity, Status
from heimdall.engines.trivy import checks as trivy_checks
from heimdall.engines.trivy.runner import TrivyResult, TrivyUnavailableError
from heimdall.engines.trivy.workloads import (
    WORKLOAD_KINDS,
    WorkloadSnapshot,
    image_references,
    sanitize_manifest,
    snapshot_from_objects,
    write_manifests,
)

CLEAN: dict[str, Any] = {"Results": []}
DIGEST = "sha256:" + "a" * 64


class FakeEngine:
    def __init__(self, report: dict[str, Any] | None = None, *, missing: bool = False) -> None:
        self.report = report or CLEAN
        self.missing = missing
        self.scans: list[tuple[str, str, list[str]]] = []

    def version(self) -> str:
        if self.missing:
            raise TrivyUnavailableError("Trivy is not installed")
        return "0.77.0"

    def scan(self, command: str, target: str, arguments: Iterable[str] = ()) -> TrivyResult:
        self.scans.append((command, target, list(arguments)))
        return TrivyResult("0.77.0", self.report)


class FakeReader:
    def __init__(self, snapshot: WorkloadSnapshot) -> None:
        self.snapshot = snapshot

    def read(self, kube_context: str) -> WorkloadSnapshot:
        return self.snapshot


class Repo:
    def __init__(self, full_name: str) -> None:
        self.full_name = full_name


class FakeGithub:
    def repositories(self) -> list[Repo]:
        return [Repo("o/a"), Repo("o/b")]


def run(check: type[Any], targets: dict[str, Any], clients: dict[str, Any]) -> list[Any]:
    result = Runner().run([check], ScanContext(targets=targets, clients=clients))
    return list(result.findings)


def test_image_check_scans_explicit_images_without_daemon() -> None:
    """REQ-0018-13/14: remote image source, severity filter, clean PASS."""
    engine = FakeEngine()
    findings = run(
        trivy_checks.TrivyImageScan,
        {"images": ["alpine:3"], "min_vuln_severity": Severity.HIGH, "in_cluster": False},
        {"trivy": engine},
    )
    command, target, arguments = engine.scans[0]
    assert (command, target) == ("image", "alpine:3")
    assert arguments[arguments.index("--image-src") + 1] == "remote"
    assert arguments[arguments.index("--severity") + 1] == "CRITICAL,HIGH"
    assert [f.status for f in findings] == [Status.PASS]
    assert findings[0].engine == "trivy"
    assert findings[0].provider == "gke"


def test_image_check_uses_workload_images_and_skips_when_empty() -> None:
    """REQ-0018-15/16"""
    reader = FakeReader(WorkloadSnapshot(images=["gcr.io/p/app@" + DIGEST]))
    engine = FakeEngine()
    run(
        trivy_checks.TrivyImageScan,
        {"images": ["gcr.io/p/app@" + DIGEST], "kube_contexts": ["ctx"]},
        {"trivy": engine, "trivy_workloads": reader},
    )
    assert len(engine.scans) == 1
    skipped = run(trivy_checks.TrivyImageScan, {}, {"trivy": FakeEngine()})
    assert skipped[0].status is Status.SKIPPED
    assert "--image" in skipped[0].message


def test_missing_trivy_is_skipped() -> None:
    """REQ-0018-06"""
    findings = run(
        trivy_checks.TrivyImageScan, {"images": ["x"]}, {"trivy": FakeEngine(missing=True)}
    )
    assert findings[0].status is Status.SKIPPED


def test_repo_scan_requires_flag_and_licenses_are_opt_in() -> None:
    """REQ-0018-17/18"""
    gh = FakeGithub()
    skipped = run(trivy_checks.TrivyRepoScan, {}, {"trivy": FakeEngine(), "github": gh})
    assert skipped[0].status is Status.SKIPPED
    assert "--scan-all-repos" in skipped[0].message
    engine = FakeEngine()
    run(trivy_checks.TrivyRepoScan, {"scan_all_repos": True}, {"trivy": engine, "github": gh})
    assert [s[1] for s in engine.scans] == ["https://github.com/o/a", "https://github.com/o/b"]
    assert "license" not in engine.scans[0][2][engine.scans[0][2].index("--scanners") + 1]
    engine = FakeEngine()
    run(
        trivy_checks.TrivyRepoScan,
        {"explicit_repositories": ["o/a"], "scan_licenses": True},
        {"trivy": engine, "github": gh},
    )
    assert "license" in engine.scans[0][2][engine.scans[0][2].index("--scanners") + 1]


def test_workload_scan_exports_manifests_not_secrets(tmp_path: Path) -> None:
    """REQ-0018-19/25: only workload kinds, env values stripped, never trivy k8s."""
    pod = {
        "metadata": {"name": "p", "namespace": "ns", "annotations": {"a": "b"}},
        "spec": {
            "containers": [{"name": "c", "image": "i", "env": [{"name": "K", "value": "hunter2"}]}]
        },
        "status": {"phase": "Running"},
    }
    objects: dict[str, Any] = {
        "Pod": [pod],
        "Secret": [{"metadata": {"name": "s"}}],
        "Deployment": [pod],
    }
    snapshot = snapshot_from_objects(objects)
    assert write_manifests(snapshot.manifests, tmp_path) == 2
    text = "".join(p.read_text() for p in tmp_path.iterdir())
    assert "hunter2" not in text
    assert "Secret" not in text
    assert "annotations" not in text
    assert {m["kind"] for m in snapshot.manifests} <= set(WORKLOAD_KINDS)
    engine = FakeEngine()
    run(
        trivy_checks.TrivyWorkloadConfigScan,
        {"kube_contexts": ["ctx"]},
        {"trivy": engine, "trivy_workloads": FakeReader(snapshot)},
    )
    assert engine.scans[0][0] == "config"


def test_image_references_prefer_digests_and_include_init_containers() -> None:
    """REQ-0018-15"""
    pod = {
        "spec": {
            "containers": [{"name": "a", "image": "app:1"}],
            "initContainers": [{"name": "i", "image": "init:1"}],
        },
        "status": {
            "containerStatuses": [{"name": "a", "imageID": "docker-pullable://app@" + DIGEST}]
        },
    }
    assert image_references([pod, pod]) == ["app@" + DIGEST, "init:1"]
    assert sanitize_manifest({"status": 1}, "Pod")["kind"] == "Pod"


def test_cli_rejects_content_options_without_trivy_engine(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0018-41"""
    code = main(["scan", "gke", "--project", "p", "--engine", "prowler", "--image", "x"])
    assert code == 2
    assert "--image requires the trivy engine" in capsys.readouterr().err


def test_trivy_checks_listed_without_trivy_installed(capsys: pytest.CaptureFixture[str]) -> None:
    """REQ-0018-09"""
    assert main(["checks", "--engine", "trivy", "--format", "json"]) == 0
    ids = {c["id"] for c in json.loads(capsys.readouterr().out)}
    assert ids == {"trivy.image.scan", "trivy.repo.scan", "trivy.workload.config_scan"}
