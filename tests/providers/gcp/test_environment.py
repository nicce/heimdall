"""Tests for hierarchy discovery and the GcpCheck base class."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, Status
from secassess.providers.gcp.checks.base import GcpCheck, parse_duration_seconds, parse_time
from secassess.providers.gcp.environment import GcpEnvironment, Project
from secassess.providers.gcp.errors import ApiDisabledError, PermissionDeniedError
from tests.conftest import FIXED_TIME
from tests.providers.gcp.fake import (
    FakeGcpApi,
    api_with_projects,
    make_env,
    project_json,
    run_check,
)


def org_tree() -> FakeGcpApi:
    """organizations/9 -> p-root, folders/1 -> (p-a, folders/2 -> p-b), folders/3 (deleted)."""
    api = FakeGcpApi()
    api.set(
        "list_projects",
        "organizations/9",
        value=[
            project_json("p-root", "10"),
            {**project_json("p-gone", "11"), "state": "DELETE_REQUESTED"},
        ],
    )
    api.set(
        "list_folders",
        "organizations/9",
        value=[
            {"name": "folders/1", "parent": "organizations/9", "state": "ACTIVE"},
            {"name": "folders/3", "parent": "organizations/9", "state": "DELETE_REQUESTED"},
        ],
    )
    api.set("list_projects", "folders/1", value=[project_json("p-a", "20", "folders/1")])
    api.set(
        "list_folders",
        "folders/1",
        value=[{"name": "folders/2", "parent": "folders/1", "state": "ACTIVE"}],
    )
    api.set("list_projects", "folders/2", value=[project_json("p-b", "30", "folders/2")])
    api.set("get_folder", "folders/1", value={"name": "folders/1", "parent": "organizations/9"})
    api.set("get_folder", "folders/2", value={"name": "folders/2", "parent": "folders/1"})
    return api


def test_org_discovery_is_recursive_and_active_only() -> None:
    """REQ-0003-21"""
    env = GcpEnvironment(org_tree(), org_id="organizations/9")
    projects = {p.id: p for p in env.projects()}
    assert list(projects) == ["p-a", "p-b", "p-root"]
    assert projects["p-root"] == Project("p-root", "10", ("organizations/9",))
    assert projects["p-b"].ancestors == ("folders/2", "folders/1", "organizations/9")
    assert env.hierarchy() == ["organizations/9", "folders/1", "folders/2"]
    assert env.org_id == "9"


def test_discovery_runs_once() -> None:
    """REQ-0003-21"""
    api = org_tree()
    env = GcpEnvironment(api, org_id="9")
    env.projects()
    calls = len(api.calls)
    env.projects()
    env.hierarchy()
    assert len(api.calls) == calls


def test_folder_scope_limits_discovery_and_resolves_ancestors() -> None:
    """REQ-0003-22"""
    api = org_tree()
    env = GcpEnvironment(api, folders=["2"])
    projects = env.projects()
    assert [p.id for p in projects] == ["p-b"]
    assert projects[0].ancestors == ("folders/2", "folders/1", "organizations/9")
    assert env.hierarchy() == ["folders/2"]
    assert ("list_projects", "organizations/9") not in api.calls


def test_project_scope_limits_discovery_and_resolves_ancestors() -> None:
    """REQ-0003-22"""
    api = org_tree()
    api.set("get_project", "p-b", value=project_json("p-b", "30", "folders/2"))
    api.set("get_project", "p-root", value=project_json("p-root", "10"))
    api.set("get_project", "p-off", value={**project_json("p-off"), "state": "DELETE_REQUESTED"})
    env = GcpEnvironment(api, org_id="9", projects=["p-b", "p-root", "p-off"])
    projects = {p.id: p for p in env.projects()}
    assert list(projects) == ["p-b", "p-root"]
    assert projects["p-b"].ancestors == ("folders/2", "folders/1", "organizations/9")
    assert projects["p-root"].ancestors == ("organizations/9",)
    assert env.hierarchy() == ["organizations/9"]
    assert not any(call[0] == "list_projects" for call in api.calls)


def test_exclude_project_globs() -> None:
    """REQ-0003-23"""
    env = GcpEnvironment(org_tree(), org_id="9", exclude_projects=["p-a", "*-root"])
    assert [p.id for p in env.projects()] == ["p-b"]


def test_environment_defaults() -> None:
    """REQ-0003-20"""
    env = GcpEnvironment(FakeGcpApi(), allowed_domains=["Example.COM"])
    assert env.projects() == []
    assert env.hierarchy() == []
    assert env.org_resource is None
    assert env.allowed_domains == ("example.com",)
    assert env.now().tzinfo is not None
    assert make_env(FakeGcpApi(), projects=()).now() == FIXED_TIME


class _ProbeCheck(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.test.probe",
        title="Probe",
        description="Test check",
        provider="gcp",
        scope="foundation",
        severity=Severity.LOW,
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            api.list_networks(project.id)
            yield self.passed(project.resource, "ok")

        yield from self.per_project(context, evaluate)


class _OrgProbeCheck(_ProbeCheck):
    def run(self, context: ScanContext) -> Iterator[Finding]:
        org = self.require_org(context)
        yield self.passed(org, "org ok")


def test_per_project_isolates_api_errors() -> None:
    """REQ-0003-25"""
    api = api_with_projects("p1", "p2", "p3")
    api.fail("list_networks", "p1", error=ApiDisabledError("compute disabled"))
    api.fail("list_networks", "p2", error=PermissionDeniedError("HTTP 403: denied"))
    findings = run_check(_ProbeCheck, make_env(api, projects=["p1", "p2", "p3"]))
    by_resource = {f.resource: f for f in findings}
    assert by_resource["projects/p1"].status is Status.SKIPPED
    assert "compute disabled" in by_resource["projects/p1"].message
    assert by_resource["projects/p2"].status is Status.ERROR
    assert "PermissionDeniedError" in by_resource["projects/p2"].message
    assert by_resource["projects/p3"].status is Status.PASS


def test_require_org_skips_without_org() -> None:
    """REQ-0003-24"""
    findings = run_check(_OrgProbeCheck, make_env(FakeGcpApi(), projects=(), org_id=None))
    assert [f.status for f in findings] == [Status.SKIPPED]
    assert "--org" in findings[0].message
    findings = run_check(_OrgProbeCheck, make_env(FakeGcpApi(), projects=()))
    assert [(f.status, f.resource) for f in findings] == [(Status.PASS, "organizations/9")]


def test_time_parsing_helpers() -> None:
    assert parse_time("2026-01-01T12:00:00Z") == FIXED_TIME
    assert parse_time("2026-01-01T12:00:00.123456789Z").microsecond == 123456
    assert parse_time("2026-01-01T13:00:00.5+01:00") == FIXED_TIME.replace(microsecond=500000)
    assert parse_time("2026-01-01T12:00:00") == FIXED_TIME
    assert parse_duration_seconds("7776000s") == 7776000


def test_checks_package_does_not_import_googleapiclient() -> None:
    """REQ-0003-02"""
    code = (
        "import sys, secassess.cli, secassess.providers.gcp.checks;"
        "assert 'googleapiclient' not in sys.modules, 'googleapiclient imported';"
        "assert 'google.auth' not in sys.modules, 'google.auth imported'"
    )
    subprocess.run([sys.executable, "-c", code], check=True)  # noqa: S603 - fixed argv
