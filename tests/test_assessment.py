"""REQ-0017: combined CLI and concurrent provider execution without live APIs."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterable
from pathlib import Path

import pytest

from heimdall.assessment import select_checks
from heimdall.cli import build_parser, main
from heimdall.core import Check, Finding, Registry, Runner, ScanContext
from heimdall.engines.prowler.checks import ProwlerGithubScan
from heimdall.providers.gcp.api import GcpApi
from heimdall.providers.gcp.environment import GcpEnvironment
from heimdall.providers.github.rest import RestGithubApi
from tests.conftest import CheckFactory
from tests.engines.test_prowler_cli import calls, stub
from tests.engines.test_prowler_parser import record
from tests.providers.gcp.fake import FakeGcpApi


def google_api(_quota: str | None) -> FakeGcpApi:
    return (
        FakeGcpApi()
        .set("get_project", "production", value={"projectId": "production", "name": "projects/1"})
        .set(
            "list_projects",
            "organizations/123",
            value=[
                {"projectId": "production", "name": "projects/1"},
                {"projectId": "sandbox-a", "name": "projects/2"},
                {"projectId": "inactive", "name": "projects/3", "state": "DELETE_REQUESTED"},
            ],
        )
    )


def _args(*options: str) -> list[str]:
    return ["scan", "all", "--engine", "native", "--format", "json", "--inline", *options]


def test_parallel_scope_and_isolated_clients(
    check_factory: CheckFactory,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-02/03/06/09/12/13/14/20: discovery and checks overlap."""
    registry = Registry()
    github_running = threading.Event()
    google_running = threading.Barrier(2)
    clients: list[GcpApi] = []
    discovery_calls: list[str] = []

    class Api(FakeGcpApi):
        def list_projects(self, parent: str) -> list[dict[str, object]]:
            assert github_running.wait(5), "GitHub must run alongside Google discovery"
            discovery_calls.append(parent)
            return [
                {"projectId": "production", "name": "projects/1"},
                {"projectId": "production", "name": "projects/1"},
                {"projectId": "sandbox-a", "name": "projects/2"},
            ]

    def factory(quota: str | None) -> Api:
        assert quota == "quota-project"
        return Api()

    def run_google(check: Check, context: ScanContext) -> Iterable[Finding]:
        env = context.client(check.metadata.provider)
        clients.append(env.api)
        projects = (
            [p.id for p in env.projects()]
            if check.metadata.provider == "gcp"
            else list(env.projects)
        )
        assert projects == ["production"]
        assert context.targets["projects"] == ["production"]
        google_running.wait(timeout=5)
        yield check.passed("projects/production", "ok")

    def run_github(check: Check, context: ScanContext) -> Iterable[Finding]:
        github_running.set()
        yield check.failed("repos/acme/example", "review")

    for provider in ("gcp", "gke"):
        registry.register(check_factory(f"{provider}.test", run=run_google, provider=provider))
    registry.register(check_factory("github.test", run=run_github, provider="github"))
    monkeypatch.setenv("GH_TOKEN", "test-token")
    monkeypatch.setattr(RestGithubApi, "list_org_repos", lambda self, org: [])
    assert (
        main(
            _args(
                "--gcp-org",
                "123",
                "--github-org",
                "acme",
                "--exclude-project",
                "sandbox-*",
                "--quota-project",
                "quota-project",
            ),
            registry=registry,
            gcp_api_factory=factory,
        )
        == 0
    )
    output = capsys.readouterr()
    result = json.loads(output.out)
    assert discovery_calls == ["organizations/123"]
    assert len(clients) == 2
    assert clients[0] is not clients[1]
    assert result["assessment"]["completeness"] == "complete"
    assert [run["provider"] for run in result["assessment"]["providers"]] == [
        "gcp",
        "gke",
        "github",
    ]
    assert {f["provider"] for f in result["findings"]} == {"gcp", "gke", "github"}
    assert result["findings"][0]["status"] == "FAIL"
    assert "github: completed" in output.err


def test_prowler_error_diagnostics_make_combined_provider_assessment_partial(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0010-62: preserve findings and mark the affected provider incomplete."""
    path, _log = stub(tmp_path, [record(unmapped={"provider": "github"})], diagnostics=True)
    monkeypatch.setenv("GH_TOKEN", "test-token")
    monkeypatch.setattr(RestGithubApi, "list_org_repos", lambda self, org: [])
    monkeypatch.setattr(
        RestGithubApi,
        "get_org",
        lambda self, org: {"two_factor_requirement_enabled": True},
    )
    assert (
        main(
            [
                "scan",
                "all",
                "--github-org",
                "acme",
                "--prowler-path",
                path,
                "--format",
                "json",
                "--inline",
            ],
            gcp_api_factory=google_api,
        )
        == 3
    )
    result = json.loads(capsys.readouterr().out)
    github_run = next(
        run for run in result["assessment"]["providers"] if run["provider"] == "github"
    )
    assert result["assessment"]["completeness"] == "partial"
    assert github_run["state"] == "error"
    assert {"ERROR", "FAIL"} <= {finding["status"] for finding in result["findings"]}


@pytest.mark.parametrize(
    "options",
    [
        [],
        ["--project", "production", "--min-approvals", "1"],
        ["--github-org", "acme", "--cluster", "cluster-a"],
        ["--github-org", "acme", "--quota-project", "quota"],
        ["--repo", "invalid"],
        ["--repo", "owner/repo", "--min-approvals", "-1"],
        ["--project", "production", "--check", "github.test"],
        ["--project", "production", "--exclude-check", "missing.check"],
        ["--project", "production", "--prowler-timeout", "0"],
    ],
)
def test_invalid_input_never_creates_clients(
    options: list[str],
    check_factory: CheckFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-04/05/07/08: reject invalid input before any API calls."""
    registry = Registry()
    registry.register(check_factory("github.test", provider="github"))

    def forbidden(_quota: str | None) -> GcpApi:
        pytest.fail("invalid commands must not create clients")

    assert main(_args(*options), registry=registry, gcp_api_factory=forbidden) == 2
    assert "error:" in capsys.readouterr().err


def test_org_is_ambiguous() -> None:
    """REQ-0017-02: retain distinct organization meanings."""
    with pytest.raises(SystemExit) as error:
        main(_args("--org", "123"))
    assert error.value.code == 2


def test_no_checks_no_credentials(
    check_factory: CheckFactory,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-04/11: no selected checks requires no SDK, token, or target APIs."""
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    registry = Registry()
    registry.register(check_factory("github.test", provider="github"))
    assert (
        main(_args("--github-org", "acme", "--exclude-check", "github.test"), registry=registry)
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert [r["state"] for r in result["assessment"]["providers"]] == [
        "not_selected",
        "not_selected",
        "empty",
    ]
    assert result["checks"] == []


def test_shared_discovery_failure_retains_github(
    check_factory: CheckFactory,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-09/10/15/19/21: partial report survives failed Google discovery."""
    registry = Registry()
    for provider in ("gcp", "gke", "github"):
        registry.register(check_factory(f"{provider}.test", provider=provider))
    monkeypatch.setenv("GH_TOKEN", "hidden-token")
    monkeypatch.setattr(RestGithubApi, "list_org_repos", lambda self, org: [])

    def fail(_quota: str | None) -> GcpApi:
        raise RuntimeError("discovery denied hidden-token")

    assert (
        main(
            _args("--project", "production", "--github-org", "acme", "--fail-on", "never"),
            registry=registry,
            gcp_api_factory=fail,
        )
        == 3
    )
    output = capsys.readouterr()
    assert "hidden-token" not in output.out + output.err
    result = json.loads(output.out)
    assert result["assessment"]["completeness"] == "partial"
    assert [r["state"] for r in result["assessment"]["providers"]] == [
        "error",
        "error",
        "completed",
    ]
    assert result["checks"] == ["github.test"]


@pytest.mark.parametrize(
    ("status", "fail_on", "expected"),
    [
        ("FAIL", "never", 0),
        ("FAIL", "HIGH", 1),
        ("ERROR", "never", 3),
        ("SKIPPED", "HIGH", 0),
        ("MANUAL", "HIGH", 0),
    ],
)
def test_exit_codes(
    status: str,
    fail_on: str,
    expected: int,
    check_factory: CheckFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-15/21: security failure and operational failure are distinct."""

    def run(check: Check, context: ScanContext) -> Iterable[Finding]:
        yield getattr(
            check,
            {
                "FAIL": "failed",
                "ERROR": "error",
                "SKIPPED": "skipped",
                "MANUAL": "manual",
            }[status],
        )("project/production", "test outcome")

    registry = Registry()
    registry.register(check_factory("gcp.test", provider="gcp", run=run))
    assert (
        main(
            _args("--project", "production", "--fail-on", fail_on),
            registry=registry,
            gcp_api_factory=google_api,
        )
        == expected
    )
    result = json.loads(capsys.readouterr().out)
    assert result["assessment"]["completeness"] == ("partial" if status == "ERROR" else "complete")


def test_scope_exclusions_do_not_broaden_scan(
    check_factory: CheckFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-03/04/11: empty resolved scope never scans default projects."""
    registry = Registry()
    registry.register(check_factory("gke.test", provider="gke"))
    assert (
        main(
            _args("--project", "production", "--exclude-project", "*"),
            registry=registry,
            gcp_api_factory=google_api,
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["assessment"]["providers"][1]["state"] == "empty"
    assert result["findings"] == []


def test_gcp_check_error_does_not_block_gke(
    check_factory: CheckFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-09/10: scope stays usable when GCP checks fail."""

    def fail(check: Check, context: ScanContext) -> Iterable[Finding]:
        raise RuntimeError("check failure")

    registry = Registry()
    registry.register(check_factory("gcp.test", provider="gcp", run=fail))
    registry.register(check_factory("gke.test", provider="gke"))
    assert (
        main(_args("--project", "production"), registry=registry, gcp_api_factory=google_api) == 3
    )
    result = json.loads(capsys.readouterr().out)
    assert [r["state"] for r in result["assessment"]["providers"]] == [
        "error",
        "completed",
        "not_selected",
    ]
    assert result["checks"] == ["gcp.test", "gke.test"]


def test_policy_updates_provider_counts(
    tmp_path: Path,
    check_factory: CheckFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-16: aggregate once, preserve coverage, count effective statuses."""
    policy = tmp_path / "policy.toml"
    policy.write_text('[[references]]\nframework = "not-in-scope"\n', encoding="utf-8")
    registry = Registry()

    def run(check: Check, context: ScanContext) -> Iterable[Finding]:
        yield check.failed("p", "outside reference scope")
        yield check.error("p2", "access denied")

    registry.register(check_factory("gcp.test", provider="gcp", run=run))
    assert (
        main(
            _args("--project", "production", "--policy", str(policy)),
            registry=registry,
            gcp_api_factory=google_api,
        )
        == 3
    )
    result = json.loads(capsys.readouterr().out)
    counts = result["assessment"]["providers"][0]["counts"]
    assert counts["MANUAL"] == 1
    assert counts["FAIL"] == 0
    assert counts["ERROR"] == 1
    assert result["assessment"]["completeness"] == "partial"


def test_output_failure_is_operational(
    tmp_path: Path,
    check_factory: CheckFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-19/21: report write errors cannot appear successful."""
    registry = Registry()
    registry.register(check_factory("gcp.test", provider="gcp"))
    assert (
        main(
            [
                "scan",
                "all",
                "--project",
                "production",
                "--engine",
                "native",
                "--output",
                str(tmp_path),
            ],
            registry=registry,
            gcp_api_factory=google_api,
        )
        == 3
    )
    assert "could not write report" in capsys.readouterr().err


def test_engine_defaults_match_single_provider() -> None:
    """REQ-0017-01/07: scan all does not imply --engine all."""
    parser = build_parser()
    assert parser.parse_args(["scan", "all", "--project", "p"]).engine is None
    assert parser.parse_args(["scan", "gcp", "--project", "p"]).engine is None


def test_mixed_checks_and_known_unselected_exclusion(
    check_factory: CheckFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-07: validate selectors globally, not against each provider."""
    registry = Registry()
    for provider in ("gcp", "gke", "github"):
        registry.register(check_factory(f"{provider}.test", provider=provider))
    assert (
        main(
            _args(
                "--project",
                "production",
                "--check",
                "gke.test",
                "--check",
                "gcp.test",
                "--exclude-check",
                "github.test",
            ),
            registry=registry,
            gcp_api_factory=google_api,
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["checks"] == ["gcp.test", "gke.test"]


def test_scope_precedence_and_cached_snapshot() -> None:
    """REQ-0017-03: existing explicit-project precedence and detached caches."""
    api = google_api(None)
    env = GcpEnvironment(api, org_id="123", folders=["456"], projects=["production"])
    scope = env.resolved_scope()
    second_api = FakeGcpApi()
    copied = GcpEnvironment(second_api, org_id="123", resolved_scope=scope)
    assert [p.id for p in copied.projects()] == ["production"]
    assert copied.hierarchy() == ["organizations/123"]
    assert second_api.calls == []
    assert ("list_projects", "organizations/123") not in api.calls
    assert env.resolved_scope() == scope
    assert sum(call[0] == "get_project" for call in api.calls) == 1


def test_folder_discovery_exclusions() -> None:
    """REQ-0017-03: selected folders recurse and apply exclusions before GKE."""
    api = FakeGcpApi().set(
        "list_projects",
        "folders/456",
        value=[
            {"projectId": "keep", "name": "projects/1"},
            {"projectId": "drop", "name": "projects/2"},
        ],
    )
    env = GcpEnvironment(api, org_id="123", folders=["456"], exclude_projects=["drop"])
    assert [p.id for p in env.resolved_scope().projects] == ["keep"]
    assert "folders/456" in env.hierarchy()
    assert ("list_projects", "organizations/123") not in api.calls


def test_invalid_policy_before_clients(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-08: invalid policy does not initiate scanning."""
    policy = tmp_path / "invalid.toml"
    policy.write_text("unknown = true\n", encoding="utf-8")
    assert main(_args("--project", "production", "--policy", str(policy))) == 2
    assert "could not load assessment policy" in capsys.readouterr().err


def test_unknown_cluster_and_out_of_scope_context(
    check_factory: CheckFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-03/09: GKE target errors do not discard GCP results."""
    registry = Registry()
    for provider in ("gcp", "gke"):
        registry.register(check_factory(f"{provider}.test", provider=provider))
    for flag, target in (("--cluster", "missing"), ("--kube-context", "gke_other_loc_cluster")):
        assert (
            main(
                _args("--project", "production", flag, target),
                registry=registry,
                gcp_api_factory=google_api,
            )
            == 3
        )
        result = json.loads(capsys.readouterr().out)
        assert result["assessment"]["providers"][0]["state"] == "completed"
        assert result["assessment"]["providers"][1]["state"] == "error"


def test_default_external_engine_receives_shared_scope(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-03/07/14/20: native and external scans share resolved scope."""
    executable, log = stub(tmp_path, [record()])
    assert (
        main(
            [
                "scan",
                "all",
                "--gcp-org",
                "123",
                "--exclude-project",
                "sandbox-*",
                "--no-in-cluster",
                "--prowler-path",
                executable,
                "--format",
                "json",
                "--inline",
            ],
            gcp_api_factory=google_api,
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    invocations = calls(log)
    assert len(invocations) == 2
    for invocation in invocations:
        assert invocation[invocation.index("--project-id") + 1 :] == ["production"]
    assert {f["provider"] for f in result["findings"]} == {"gcp", "gke"}
    assert all(f["engine"] == "prowler" for f in result["findings"] if f["status"] != "SKIPPED")


def test_engine_resolution_selects_defaults_not_all() -> None:
    """REQ-0017-07: absent --engine selects defaults; --check searches all."""
    parser = build_parser()
    from heimdall.core.registry import default_registry  # noqa: PLC0415 - test default catalog

    defaults = select_checks(parser.parse_args(["scan", "all", "--project", "p"]), default_registry)
    assert {c.metadata.engine for c in defaults} == {"prowler", "trivy"}
    native = next(
        check
        for check in default_registry.all()
        if check.metadata.provider == "gcp" and check.metadata.engine == "native"
    )
    explicit = select_checks(
        parser.parse_args(["scan", "all", "--project", "p", "--check", native.metadata.id]),
        default_registry,
    )
    assert len(explicit) == 1
    assert explicit[0].metadata.engine == "native"


def test_runner_completion_events_and_provenance(check_factory: CheckFactory) -> None:
    """REQ-0017-12/14: completion is after execution, including synthetic errors."""
    events: list[str] = []

    def run(check: Check, context: ScanContext) -> Iterable[Finding]:
        events.append("executing")
        raise RuntimeError("permission denied")

    check = check_factory("opaque.check", provider="gke", run=run)
    result = Runner().run(
        [check],
        ScanContext(),
        on_progress=lambda index, total, check_id: events.append("started"),
        on_complete=lambda index, total, check_id: events.append("completed"),
    )
    assert events == ["started", "executing", "completed"]
    assert result.findings[0].provider == "gke"
    assert result.findings[0].to_dict()["provider"] == "gke"


def test_default_path_is_one_combined_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    check_factory: CheckFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-19: default Markdown, one file, combined naming, stderr progress."""
    monkeypatch.chdir(tmp_path)
    registry = Registry()
    for provider in ("gcp", "gke"):
        registry.register(check_factory(f"{provider}.test", provider=provider))
    assert (
        main(
            ["scan", "all", "--project", "production", "--engine", "native"],
            registry=registry,
            gcp_api_factory=google_api,
        )
        == 0
    )
    files = list((tmp_path / ".reports").iterdir())
    assert len(files) == 1
    assert files[0].name.startswith("native-all-")
    assert files[0].suffix == ".md"
    assert "gcp.test" in files[0].read_text()
    assert "gke.test" in files[0].read_text()
    assert capsys.readouterr().out == ""


def test_missing_github_credentials_is_partial_not_skipped(
    check_factory: CheckFactory,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-0017-04/06/09/21: selected credentials fail explicitly, unselected don't."""
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    registry = Registry()
    registry.register(check_factory("github.test", provider="github"))
    assert main(_args("--github-org", "acme"), registry=registry) == 3
    result = json.loads(capsys.readouterr().out)
    assert result["assessment"]["providers"][2]["state"] == "error"
    assert "credentials" in result["assessment"]["providers"][2]["reason"]
    assert result["assessment"]["providers"][0]["state"] == "not_selected"


def test_external_github_scope_keeps_org_without_broadening_repositories() -> None:
    """REQ-0017-03/05/09: resolved exclusions do not disable organization checks."""
    check = ProwlerGithubScan()
    invocation = check.invocations(
        ScanContext(
            targets={
                "org": "acme",
                "repositories": ["acme/keep"],
                "resolved_repositories": True,
            }
        )
    )[0]
    assert list(invocation.arguments) == [
        "--no-github-actions",
        "--organization",
        "acme",
        "--repository",
        "acme/keep",
    ]
    empty = check.invocations(
        ScanContext(
            targets={
                "org": "acme",
                "repositories": [],
                "resolved_repositories": True,
            }
        )
    )[0]
    assert list(empty.arguments) == [
        "--no-github-actions",
        "--service",
        "organization",
        "--organization",
        "acme",
    ]


def test_interruption_joins_provider_workers(
    check_factory: CheckFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-0017-09/12: interruption leaves no assessment workers or renderer."""
    registry = Registry()
    github_started = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    existing = set(threading.enumerate())

    def run(check: Check, context: ScanContext) -> Iterable[Finding]:
        github_started.set()
        assert release.wait(5)
        finished.set()
        yield check.passed("repo", "done")

    def interrupt(_quota: str | None) -> GcpApi:
        assert github_started.wait(5)
        release.set()
        raise KeyboardInterrupt

    registry.register(check_factory("github.test", provider="github", run=run))
    registry.register(check_factory("gcp.test", provider="gcp"))
    monkeypatch.setenv("GH_TOKEN", "test-token")
    monkeypatch.setattr(RestGithubApi, "list_org_repos", lambda self, org: [])
    with pytest.raises(KeyboardInterrupt):
        main(
            _args("--project", "production", "--github-org", "acme"),
            registry=registry,
            gcp_api_factory=interrupt,
        )
    assert finished.is_set()
    assert not [
        thread
        for thread in threading.enumerate()
        if thread not in existing and thread.name.startswith("heimdall")
    ]
