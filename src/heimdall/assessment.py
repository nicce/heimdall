"""Parallel provider orchestration, independent of report rendering."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial

from heimdall.core import Check, Runner, ScanContext, ScanResult, Severity, Status
from heimdall.core.registry import Registry
from heimdall.core.runner import Assessment, ProviderRun, _sort_key
from heimdall.engines import resolve_engines
from heimdall.engines.prowler.kubeconfig import context_name
from heimdall.engines.prowler.runner import ProwlerEngine
from heimdall.engines.trivy import options as trivy_options
from heimdall.progress import AssessmentProgress
from heimdall.providers.gcp.api import GcpApi
from heimdall.providers.gcp.environment import GcpEnvironment, GcpScope
from heimdall.providers.github.api import GithubApi
from heimdall.providers.github.environment import GithubEnvironment
from heimdall.providers.github.rest import token_from_environment
from heimdall.providers.gke.environment import GkeEnvironment

PROVIDERS = ("gcp", "gke", "github")
GcpFactory = Callable[[str | None], GcpApi]
GithubFactory = Callable[[str], GithubApi]


class PreparationError(Exception):
    """Provider setup failed after part of its scope was resolved."""

    def __init__(self, reason: str, resolved_scope: Mapping[str, object]) -> None:
        super().__init__(reason)
        self.resolved_scope = resolved_scope


def selected_providers(args: argparse.Namespace) -> list[str]:
    selected: list[str] = []
    if args.gcp_org or args.folder or args.project:
        selected.extend(("gcp", "gke"))
    if args.github_org or args.repo:
        selected.append("github")
    return selected


def select_checks(args: argparse.Namespace, registry: Registry) -> list[type[Check]]:
    """Validate all selectors before credentials or target resolution."""
    selected = selected_providers(args)
    if not selected:
        raise ValueError("at least one Google Cloud or GitHub scope is required")
    _validate_options(args, selected)
    for check_id in [*(args.check or ()), *args.exclude_check]:
        registry.get(check_id)
    for check_id in args.check or ():
        if registry.get(check_id).metadata.provider not in selected:
            raise ValueError(f"check {check_id} belongs to a provider without scope")
    exclude = list(args.exclude_check)
    if args.no_in_cluster:
        exclude.extend(["prowler.gke.in_cluster_scan", "trivy.workload.config_scan"])
    return registry.select(
        providers=selected,
        engines=resolve_engines(args.engine, explicit_checks=bool(args.check)),
        include=args.check,
        exclude=exclude,
        min_severity=Severity(args.min_severity),
    )


def _validate_options(args: argparse.Namespace, selected: list[str]) -> None:
    groups = {
        "gcp": ("allowed_domain", "monitoring_project"),
        "gke": ("cluster", "kube_context", "no_in_cluster"),
        "github": ("exclude_repo", "include_archived", "include_forks", "min_approvals"),
    }
    for provider, options in groups.items():
        for option in options:
            value = getattr(args, option)
            supplied = value is not None if option == "min_approvals" else bool(value)
            if supplied and provider not in selected:
                raise ValueError(f"--{option.replace('_', '-')} requires {provider} scope")
    if "gcp" not in selected and (args.exclude_project or args.quota_project):
        raise ValueError("--exclude-project and --quota-project require Google Cloud scope")
    if args.min_approvals is not None and args.min_approvals < 0:
        raise ValueError("--min-approvals must be non-negative")
    invalid = [repo for repo in args.repo if repo.count("/") != 1 or not all(repo.split("/"))]
    if invalid:
        raise ValueError(f"invalid repository target(s): {', '.join(invalid)}")
    if args.prowler_timeout <= 0:
        raise ValueError("--prowler-timeout must be positive")
    trivy_error = trivy_options.usage_error(
        args, resolve_engines(args.engine, explicit_checks=bool(args.check))
    )
    if trivy_error:
        raise ValueError(trivy_error)
    if args.image and "gke" not in selected:
        raise ValueError("--image requires gke scope")
    if (args.scan_all_repos or args.scan_licenses) and "github" not in selected:
        raise ValueError("--scan-all-repos and --scan-licenses require github scope")


def _google_env(
    args: argparse.Namespace, api: GcpApi, scope: GcpScope | None = None
) -> GcpEnvironment:
    return GcpEnvironment(
        api,
        org_id=args.gcp_org,
        folders=args.folder,
        projects=args.project,
        exclude_projects=args.exclude_project,
        allowed_domains=args.allowed_domain,
        monitoring_project=args.monitoring_project,
        resolved_scope=scope,
    )


def _requested_scope(args: argparse.Namespace, provider: str) -> dict[str, object]:
    if provider == "github":
        return {
            "org": args.github_org,
            "repositories": args.repo,
            "exclude_repos": args.exclude_repo,
        }
    return {
        "org": args.gcp_org,
        "folders": args.folder,
        "projects": args.project,
        "exclude_projects": args.exclude_project,
        **(
            {"clusters": args.cluster, "kube_contexts": args.kube_context}
            if provider == "gke"
            else {}
        ),
    }


def _engine(args: argparse.Namespace, token: str | None = None) -> ProwlerEngine:
    return ProwlerEngine(
        args.prowler_path,
        timeout=args.prowler_timeout,
        quota_project=args.quota_project,
        extra_env={"GITHUB_PERSONAL_ACCESS_TOKEN": token} if token else None,
    )


def _error_reason(exc: Exception) -> str:
    message = f"{type(exc).__name__}: {exc}"
    token = token_from_environment()
    return message.replace(token, "***REDACTED***") if token else message


def _run(
    provider: str,
    args: argparse.Namespace,
    checks: Sequence[type[Check]],
    progress: AssessmentProgress,
    prepare: Callable[[], tuple[ScanContext, Mapping[str, object], str]],
) -> tuple[ProviderRun, ScanResult | None]:
    started = datetime.now(UTC)
    requested = _requested_scope(args, provider)
    resolved: Mapping[str, object] = {}
    progress.phase(provider, "discovering", "resolving targets")
    try:
        context, resolved, empty_reason = prepare()
        if empty_reason:
            progress.finish(provider, "empty", empty_reason)
            return ProviderRun(
                provider,
                "empty",
                requested,
                resolved,
                started,
                datetime.now(UTC),
                reason=empty_reason,
            ), None
        progress.phase(provider, "running")
        result = Runner().run(
            checks,
            context,
            on_progress=partial(progress.start_check, provider),
            on_complete=partial(progress.complete_check, provider),
        )
    except Exception as exc:  # noqa: BLE001 - provider preparation must not abort peers
        if isinstance(exc, PreparationError):
            resolved = exc.resolved_scope
        reason = _error_reason(exc)
        progress.finish(provider, "error", reason)
        return ProviderRun(
            provider, "error", requested, resolved, started, datetime.now(UTC), reason=reason
        ), None
    errors = [finding for finding in result.findings if finding.status is Status.ERROR]
    state = "error" if errors else "completed"
    reason = f"{len(errors)} check error(s); see findings" if errors else ""
    if result.findings and all(
        finding.status is Status.SKIPPED
        and finding.message
        in {
            "No resources were evaluated",
            "No active projects in scope",
            "No repositories in resolved scope",
            "No GKE clusters in scope for an in-cluster scan",
        }
        for finding in result.findings
    ):
        state, reason = "empty", "No applicable resources were evaluated"
    progress.finish(provider, state, reason)
    return ProviderRun(
        provider,
        state,
        requested,
        resolved,
        started,
        result.finished_at,
        result.checks,
        {status.value: count for status, count in result.summary().items()},
        reason,
    ), result


def _prepare_gcp(
    args: argparse.Namespace, api_factory: GcpFactory, scope: GcpScope
) -> tuple[ScanContext, Mapping[str, object], str]:
    env = _google_env(args, api_factory(args.quota_project), scope)
    targets = {
        "org": env.org_id,
        "folders": list(env.folder_targets),
        "projects": [project.id for project in scope.projects],
        "exclude_projects": args.exclude_project,
        "allowed_domains": args.allowed_domain,
        "monitoring_project": args.monitoring_project,
        "min_severity": Severity(args.min_severity),
    }
    reason = (
        "No active projects or hierarchy resources in scope"
        if not (scope.projects or env.hierarchy())
        else ""
    )
    return (
        ScanContext(targets=targets, clients={"gcp": env, "prowler": _engine(args)}),
        {
            "projects": targets["projects"],
            "hierarchy": env.hierarchy(),
        },
        reason,
    )


def _prepare_gke(
    args: argparse.Namespace, api_factory: GcpFactory, scope: GcpScope
) -> tuple[ScanContext, Mapping[str, object], str]:
    projects = [project.id for project in scope.projects]
    resolved: dict[str, object] = {"projects": projects, "clusters": args.cluster}
    if not projects:
        return ScanContext(), resolved, "No active projects in scope"
    env = GkeEnvironment(api_factory(args.quota_project), projects=projects, clusters=args.cluster)
    unknown = env.unknown_targets() if args.cluster else set()
    if unknown:
        raise ValueError(f"unknown cluster target(s): {', '.join(sorted(unknown))}")
    if args.kube_context:
        allowed = {
            context_name(cluster.project_id, cluster.location, cluster.name)
            for project in projects
            for cluster in env.clusters(project)
        }
        invalid = set(args.kube_context) - allowed
        if invalid:
            raise ValueError(
                f"kubeconfig context(s) outside resolved scope: {', '.join(sorted(invalid))}"
            )
    targets = {
        "projects": projects,
        "clusters": args.cluster,
        "kube_contexts": args.kube_context,
        "min_severity": Severity(args.min_severity),
        **trivy_options.build_targets(args),
    }
    return (
        ScanContext(
            targets=targets,
            clients={
                "gke": env,
                "prowler": _engine(args),
                "trivy": trivy_options.build_engine(args),
            },
        ),
        resolved,
        "",
    )


def _prepare_github(
    args: argparse.Namespace, api_factory: GithubFactory
) -> tuple[ScanContext, Mapping[str, object], str]:
    token = token_from_environment()
    if not token:
        raise ValueError("GitHub credentials must be provided by GITHUB_TOKEN or GH_TOKEN")
    env = GithubEnvironment(
        api_factory(token),
        org=args.github_org,
        repositories=args.repo,
        exclude_repos=args.exclude_repo,
        include_archived=args.include_archived,
        include_forks=args.include_forks,
    )
    repositories = [repo.full_name for repo in env.repositories()]
    targets = {
        "org": args.github_org,
        "repositories": repositories,
        "exclude_repos": args.exclude_repo,
        "include_archived": args.include_archived,
        "include_forks": args.include_forks,
        "min_approvals": args.min_approvals if args.min_approvals is not None else 2,
        "min_severity": Severity(args.min_severity),
        "resolved_repositories": True,
        **trivy_options.build_targets(args),
    }
    return (
        ScanContext(
            targets=targets,
            clients={
                "github": env,
                "prowler": _engine(args, token),
                "trivy": trivy_options.build_engine(args, {"GITHUB_TOKEN": token}),
            },
        ),
        {
            "org": args.github_org,
            "repositories": repositories,
        },
        "" if repositories or args.github_org else "No repositories in scope",
    )


def _resolved_google(args: argparse.Namespace, factory: GcpFactory) -> GcpScope:
    return _google_env(args, factory(args.quota_project)).resolved_scope()


def _prepare_resolved(
    provider: str,
    args: argparse.Namespace,
    factory: GcpFactory,
    scope: Future[GcpScope],
) -> tuple[ScanContext, Mapping[str, object], str]:
    resolved = scope.result()
    prepare = _prepare_gcp if provider == "gcp" else _prepare_gke
    try:
        return prepare(args, factory, resolved)
    except Exception as exc:
        raise PreparationError(
            _error_reason(exc), {"projects": [project.id for project in resolved.projects]}
        ) from exc


def run_assessment(
    args: argparse.Namespace,
    checks: Sequence[type[Check]],
    gcp_factory: GcpFactory,
    github_factory: GithubFactory,
) -> ScanResult:
    """Resolve shared scope once, run independent workers, and aggregate stably."""
    started = datetime.now(UTC)
    selected = selected_providers(args)
    planned = {
        provider: [c for c in checks if c.metadata.provider == provider] for provider in PROVIDERS
    }
    records: dict[str, ProviderRun] = {}
    results: list[ScanResult] = []
    with (
        AssessmentProgress(selected, enabled=False if args.no_progress else None) as progress,
        ThreadPoolExecutor(max_workers=len(selected), thread_name_prefix="heimdall") as executor,
    ):
        futures = {}
        for provider in PROVIDERS:
            if provider not in selected:
                records[provider] = ProviderRun(provider, "not_selected")
            elif not planned[provider]:
                records[provider] = ProviderRun(
                    provider, "empty", _requested_scope(args, provider), reason="No checks selected"
                )
                progress.finish(provider, "empty", "No checks selected")
        if planned["github"]:
            futures["github"] = executor.submit(
                _run,
                "github",
                args,
                planned["github"],
                progress,
                partial(_prepare_github, args, github_factory),
            )
        google = [p for p in ("gcp", "gke") if planned[p]]
        if google:
            for provider in google:
                progress.phase(provider, "discovering", "discovering projects")
            scope = executor.submit(_resolved_google, args, gcp_factory)
            for provider in google:
                futures[provider] = executor.submit(
                    _run,
                    provider,
                    args,
                    planned[provider],
                    progress,
                    partial(_prepare_resolved, provider, args, gcp_factory, scope),
                )
        for provider in PROVIDERS:
            if provider in futures:
                record, result = futures[provider].result()
                records[provider] = record
                if result is not None:
                    results.append(result)
    return ScanResult(
        started,
        datetime.now(UTC),
        tuple(sorted(check for result in results for check in result.checks)),
        tuple(
            sorted((finding for result in results for finding in result.findings), key=_sort_key)
        ),
        Assessment(
            tuple(records[p] for p in PROVIDERS),
            "partial"
            if any(record.state == "error" for record in records.values())
            else "complete",
        ),
    )


def refresh_counts(result: ScanResult) -> ScanResult:
    """Apply effective policy statuses to summaries without rewriting coverage."""
    if result.assessment is None:
        return result
    providers = tuple(
        replace(
            run,
            counts={
                status.value: sum(
                    f.provider == run.provider and f.status is status for f in result.findings
                )
                for status in Status
            },
        )
        for run in result.assessment.providers
    )
    return replace(result, assessment=replace(result.assessment, providers=providers))
