"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import heimdall.providers.gcp.checks  # registers GCP checks
import heimdall.providers.github.checks
import heimdall.providers.gke.checks  # noqa: F401 - registers GKE checks
from heimdall import __version__
from heimdall.assessment import refresh_counts, run_assessment, select_checks
from heimdall.core import Runner, ScanContext, ScanResult, Severity, UnknownCheckError
from heimdall.core.policy import PolicyError, apply_policy, load_policy
from heimdall.core.registry import Registry, default_registry
from heimdall.engines import ALL, DEFAULT_ENGINES, ENGINES, resolve_engines
from heimdall.engines.prowler import checks as prowler_checks  # noqa: F401 - registers checks
from heimdall.engines.prowler.runner import DEFAULT_TIMEOUT_SECONDS, ProwlerEngine
from heimdall.engines.trivy import checks as trivy_checks  # noqa: F401 - registers checks
from heimdall.engines.trivy import options as trivy_options
from heimdall.progress import progress_for
from heimdall.providers.gcp.api import GcpApi
from heimdall.providers.gcp.environment import GcpEnvironment
from heimdall.providers.gcp.errors import GcpApiError
from heimdall.providers.github.api import GithubApi
from heimdall.providers.github.environment import GithubEnvironment
from heimdall.providers.github.rest import RestGithubApi, token_from_environment
from heimdall.providers.gke.environment import GkeEnvironment
from heimdall.reporters import available_reporters, get_reporter
from heimdall.security_analysis import analyze_result

GcpApiFactory = Callable[[str | None], "GcpApi"]
GithubApiFactory = Callable[[str], GithubApi]

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3
FAIL_ON_NEVER = "never"
PROVIDERS = ("gcp", "gke", "github")
IN_CLUSTER_CHECK_IDS = ("prowler.gke.in_cluster_scan", "trivy.workload.config_scan")
GCP_EXTRA_HINT = (
    "The Google API clients are not installed. Reinstall Heimdall with: pip install heimdall-sec"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="heimdall", description="Security assessment for GCP, GKE and GitHub."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    checks = subparsers.add_parser("checks", help="List registered checks")
    checks.add_argument(
        "--provider",
        action="append",
        choices=PROVIDERS,
        help="Only list checks for this provider (repeatable)",
    )
    checks.add_argument(
        "--engine",
        action="append",
        choices=ENGINES,
        help="Only list checks of this engine (repeatable; default: all engines)",
    )
    checks.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Catalog output format (default: text)",
    )

    scan = subparsers.add_parser("scan", help="Run checks against a live environment")
    providers = scan.add_subparsers(dest="provider", required=True)
    gcp = providers.add_parser(
        "gcp",
        help="Scan Google Cloud using Application Default Credentials",
        description=(
            "Scan Google Cloud read-only. Credentials come from Application Default "
            "Credentials (gcloud auth application-default login, or an attached service account)."
        ),
    )
    scope = gcp.add_argument_group("scope (at least one required)")
    scope.add_argument("--org", help="Organisation id (e.g. 123456789012)")
    scope.add_argument("--folder", action="append", default=[], help="Folder id (repeatable)")
    scope.add_argument("--project", action="append", default=[], help="Project id (repeatable)")
    gcp.add_argument(
        "--exclude-project",
        action="append",
        default=[],
        metavar="GLOB",
        help="Skip projects whose id matches this glob (repeatable)",
    )
    gcp.add_argument(
        "--allowed-domain",
        action="append",
        default=[],
        help="Domain allowed for IAM members (repeatable)",
    )
    _add_engine_arguments(gcp)
    _add_output_arguments(gcp)
    gcp.add_argument("--quota-project", help="Project billed for API quota")

    gke = providers.add_parser(
        "gke",
        help="Scan GKE configuration using read-only Google Cloud APIs",
        description=(
            "Scan GKE cluster and node-pool configuration read-only through Google Cloud APIs. "
            "This does not connect to the Kubernetes API or inspect workloads."
        ),
    )
    gke.add_argument(
        "--project",
        action="append",
        required=True,
        help="Project id containing GKE clusters (repeatable)",
    )
    gke.add_argument(
        "--cluster",
        action="append",
        default=[],
        metavar="NAME|LOCATION/NAME",
        help=(
            "Only scan this cluster (repeatable). A bare name matches every cluster with that "
            "name; use LOCATION/NAME to be exact"
        ),
    )
    gke.add_argument(
        "--kube-context",
        action="append",
        default=[],
        metavar="CONTEXT",
        help=(
            "kubeconfig context for the Prowler in-cluster scan (repeatable). Default: "
            "contexts named gke_<project>_<location>_<cluster> found in your kubeconfig"
        ),
    )
    gke.add_argument(
        "--no-in-cluster",
        action="store_true",
        help="Skip the Prowler in-cluster Kubernetes scan",
    )
    _add_engine_arguments(gke)
    trivy_options.add_arguments(gke, images=True, repositories=False)
    _add_output_arguments(gke)
    gke.add_argument("--quota-project", help="Project billed for API quota")

    github = providers.add_parser(
        "github",
        help="Scan GitHub organisation and repository configuration",
        description=(
            "Scan GitHub organisation and repository settings read-only. "
            "Credentials come from GITHUB_TOKEN or GH_TOKEN."
        ),
    )
    github_scope = github.add_argument_group("scope (at least one required)")
    github_scope.add_argument("--org", help="GitHub organisation name")
    github_scope.add_argument(
        "--repo",
        action="append",
        default=[],
        metavar="OWNER/REPO",
        help="Only scan this repository (repeatable)",
    )
    github.add_argument(
        "--exclude-repo",
        action="append",
        default=[],
        metavar="GLOB",
        help="Skip repositories matching this glob (repeatable)",
    )
    github.add_argument("--include-archived", action="store_true")
    github.add_argument("--include-forks", action="store_true")
    github.add_argument(
        "--min-approvals",
        type=int,
        default=2,
        metavar="N",
        help="Minimum required pull-request approvals (default: 2)",
    )
    _add_engine_arguments(github)
    trivy_options.add_arguments(github, images=False, repositories=True)
    _add_output_arguments(github)
    _add_all_parser(
        providers.add_parser(
            "all",
            help="Scan targeted providers in parallel and write one combined report",
        )
    )
    return parser


def _add_all_parser(parser: argparse.ArgumentParser) -> None:
    scope = parser.add_argument_group("shared Google Cloud scope")
    scope.add_argument("--gcp-org", help="Google Cloud organisation id")
    scope.add_argument("--folder", action="append", default=[], help="Folder id (repeatable)")
    scope.add_argument(
        "--project", action="append", default=[], help="GCP/GKE project id (repeatable)"
    )
    scope.add_argument("--exclude-project", action="append", default=[], metavar="GLOB")
    scope.add_argument("--quota-project", help="Google API quota project")
    gcp = parser.add_argument_group("GCP checks")
    gcp.add_argument("--allowed-domain", action="append", default=[])
    gke = parser.add_argument_group("GKE checks")
    gke.add_argument("--cluster", action="append", default=[], metavar="NAME|LOCATION/NAME")
    gke.add_argument("--kube-context", action="append", default=[], metavar="CONTEXT")
    gke.add_argument("--no-in-cluster", action="store_true")
    github = parser.add_argument_group("GitHub scope and checks")
    github.add_argument("--github-org", help="GitHub organisation name")
    github.add_argument("--repo", action="append", default=[], metavar="OWNER/REPO")
    github.add_argument("--exclude-repo", action="append", default=[], metavar="GLOB")
    github.add_argument("--include-archived", action="store_true")
    github.add_argument("--include-forks", action="store_true")
    github.add_argument(
        "--min-approvals", type=int, metavar="N", help="Required approvals (default: 2)"
    )
    _add_engine_arguments(parser)
    trivy_options.add_arguments(parser, images=True, repositories=True)
    _add_output_arguments(parser)


def _add_engine_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("engines")
    group.add_argument(
        "--engine",
        action="append",
        choices=[*ENGINES, ALL],
        help=(
            f"Engine to run (repeatable; '{ALL}' runs every engine). "
            f"Default: {', '.join(DEFAULT_ENGINES)}, or all engines when --check is given"
        ),
    )
    group.add_argument(
        "--prowler-path",
        metavar="PATH",
        help="Prowler executable (default: HEIMDALL_PROWLER_PATH, the venv, then PATH)",
    )
    group.add_argument(
        "--prowler-timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        metavar="SECONDS",
        help=f"Timeout per Prowler run (default: {DEFAULT_TIMEOUT_SECONDS})",
    )


def _add_output_arguments(parser: argparse.ArgumentParser) -> None:
    severities = [s.value for s in Severity]
    parser.add_argument("--check", action="append", help="Only run this check id (repeatable)")
    parser.add_argument(
        "--exclude-check", action="append", default=[], help="Skip this check id (repeatable)"
    )
    parser.add_argument("--min-severity", choices=severities, default=Severity.INFO.value)
    parser.add_argument("--format", choices=available_reporters(), default="markdown")
    parser.add_argument(
        "--security-analysis",
        action="store_true",
        help="Add an informational cross-cutting analysis to the report",
    )
    parser.add_argument(
        "--analysis-endpoint",
        help="Loopback OpenAI-compatible endpoint (or HEIMDALL_ANALYSIS_ENDPOINT)",
    )
    parser.add_argument(
        "--analysis-model",
        help="Local model id (or HEIMDALL_ANALYSIS_MODEL)",
    )
    parser.add_argument(
        "--policy", type=Path, help="TOML assessment policy (reference scope and manual decisions)"
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable the progress indicator (it is only shown when stderr is a terminal)",
    )
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--output", type=Path, help="Write the report to this path")
    destination.add_argument(
        "--inline",
        action="store_true",
        help="Write the report to stdout instead of a timestamped file",
    )
    parser.add_argument(
        "--fail-on",
        choices=[FAIL_ON_NEVER, *severities],
        default=FAIL_ON_NEVER,
        help="Exit 1 if a FAIL finding has at least this severity (default: never)",
    )


def _list_checks(
    registry: Registry, providers: list[str] | None, engines: list[str] | None, output_format: str
) -> int:
    selected = registry.select(providers=providers, engines=engines)
    if output_format == "json":
        catalog = [
            {
                "id": check_cls.metadata.id,
                "provider": check_cls.metadata.provider,
                "engine": check_cls.metadata.engine,
                "scope": check_cls.metadata.scope,
                "severity": check_cls.metadata.severity.value,
                "title": check_cls.metadata.title,
                "description": check_cls.metadata.description,
                "references": [
                    {
                        "framework": reference.framework,
                        "control_id": reference.control_id,
                        "version": reference.version,
                        "url": reference.url,
                    }
                    for reference in check_cls.metadata.references
                ],
                "remediation": check_cls.metadata.remediation,
            }
            for check_cls in selected
        ]
        sys.stdout.write(json.dumps(catalog, indent=2, sort_keys=True) + "\n")
        return EXIT_OK
    for check_cls in selected:
        meta = check_cls.metadata
        sys.stdout.write(f"{meta.id}\t{meta.severity.value}\t{meta.title}\n")
    return EXIT_OK


def _default_gcp_api_factory(quota_project: str | None) -> GcpApi:
    from heimdall.providers.gcp.discovery import create_discovery_api  # noqa: PLC0415 - gcp extra

    return create_discovery_api(quota_project)


def _prowler_engine(
    args: argparse.Namespace, extra_env: Mapping[str, str] | None = None
) -> ProwlerEngine:
    return ProwlerEngine(
        args.prowler_path,
        timeout=args.prowler_timeout,
        quota_project=getattr(args, "quota_project", None),
        extra_env=extra_env,
    )


def _scan_gcp(
    args: argparse.Namespace, registry: Registry, api_factory: GcpApiFactory | None
) -> int:
    if not (args.org or args.folder or args.project):
        sys.stderr.write("error: one of --org, --folder or --project is required\n")
        return EXIT_USAGE
    try:
        checks = registry.select(
            providers=["gcp"],
            engines=resolve_engines(args.engine, explicit_checks=bool(args.check)),
            include=args.check,
            exclude=args.exclude_check,
            min_severity=Severity(args.min_severity),
        )
    except UnknownCheckError as exc:
        sys.stderr.write(f"error: unknown check id(s): {exc.args[0]}\n")
        return EXIT_USAGE
    try:
        api = (api_factory or _default_gcp_api_factory)(args.quota_project)
    except ImportError:
        sys.stderr.write(f"error: {GCP_EXTRA_HINT}\n")
        return EXIT_USAGE
    except Exception as exc:  # noqa: BLE001 - e.g. DefaultCredentialsError; report and exit
        sys.stderr.write(f"error: could not initialise GCP credentials: {exc}\n")
        return EXIT_USAGE

    env = GcpEnvironment(
        api,
        org_id=args.org,
        folders=args.folder,
        projects=args.project,
        exclude_projects=args.exclude_project,
        allowed_domains=args.allowed_domain,
    )
    targets = {
        "org": args.org,
        "folders": args.folder,
        "projects": args.project,
        "exclude_projects": args.exclude_project,
        "allowed_domains": args.allowed_domain,
        "min_severity": Severity(args.min_severity),
    }
    clients = {"gcp": env, "prowler": _prowler_engine(args)}
    with progress_for(args) as progress:
        result = Runner().run(
            checks,
            ScanContext(targets=targets, clients=clients),
            on_progress=progress,
        )

    return _finish_scan(args, result, {check.metadata.engine for check in checks})


def _scan_gke(
    args: argparse.Namespace, registry: Registry, api_factory: GcpApiFactory | None
) -> int:
    exclude = list(args.exclude_check)
    trivy_error = trivy_options.usage_error(
        args, resolve_engines(args.engine, explicit_checks=bool(args.check))
    )
    if trivy_error:
        sys.stderr.write(f"error: {trivy_error}\n")
        return EXIT_USAGE
    if args.no_in_cluster:
        exclude.extend(IN_CLUSTER_CHECK_IDS)
    try:
        checks = registry.select(
            providers=["gke"],
            engines=resolve_engines(args.engine, explicit_checks=bool(args.check)),
            include=args.check,
            exclude=exclude,
            min_severity=Severity(args.min_severity),
        )
    except UnknownCheckError as exc:
        sys.stderr.write(f"error: unknown check id(s): {exc.args[0]}\n")
        return EXIT_USAGE
    try:
        api = (api_factory or _default_gcp_api_factory)(args.quota_project)
    except ImportError:
        sys.stderr.write(f"error: {GCP_EXTRA_HINT}\n")
        return EXIT_USAGE
    except Exception as exc:  # noqa: BLE001 - e.g. DefaultCredentialsError; report and exit
        sys.stderr.write(f"error: could not initialise GCP credentials: {exc}\n")
        return EXIT_USAGE

    env = GkeEnvironment(api, projects=args.project, clusters=args.cluster)
    try:
        unknown = env.unknown_targets() if args.cluster else set()
    except GcpApiError:
        unknown = set()
    if unknown:
        sys.stderr.write(f"error: unknown cluster target(s): {', '.join(sorted(unknown))}\n")
        return EXIT_USAGE

    targets = {
        "projects": args.project,
        "clusters": args.cluster,
        "kube_contexts": args.kube_context,
        "min_severity": Severity(args.min_severity),
        **trivy_options.build_targets(args),
    }
    clients = {
        "gke": env,
        "prowler": _prowler_engine(args),
        "trivy": trivy_options.build_engine(args),
    }
    with progress_for(args) as progress:
        result = Runner().run(
            checks,
            ScanContext(targets=targets, clients=clients),
            on_progress=progress,
        )
    return _finish_scan(args, result, {check.metadata.engine for check in checks})


def _default_github_api_factory(token: str) -> RestGithubApi:
    return RestGithubApi(token)


def _scan_github(  # noqa: PLR0911 - distinct usage and credential failures
    args: argparse.Namespace, registry: Registry, api_factory: GithubApiFactory | None
) -> int:
    if not args.org and not args.repo:
        sys.stderr.write("error: one of --org or --repo is required\n")
        return EXIT_USAGE
    if args.min_approvals < 0:
        sys.stderr.write("error: --min-approvals must be non-negative\n")
        return EXIT_USAGE
    invalid = [
        target for target in args.repo if target.count("/") != 1 or not all(target.split("/"))
    ]
    if invalid:
        sys.stderr.write(f"error: invalid repository target(s): {', '.join(invalid)}\n")
        return EXIT_USAGE
    trivy_error = trivy_options.usage_error(
        args, resolve_engines(args.engine, explicit_checks=bool(args.check))
    )
    if trivy_error:
        sys.stderr.write(f"error: {trivy_error}\n")
        return EXIT_USAGE
    try:
        checks = registry.select(
            providers=["github"],
            include=args.check,
            exclude=args.exclude_check,
            min_severity=Severity(args.min_severity),
            engines=resolve_engines(args.engine, explicit_checks=bool(args.check)),
        )
    except UnknownCheckError as exc:
        sys.stderr.write(f"error: unknown check id(s): {exc.args[0]}\n")
        return EXIT_USAGE
    token = token_from_environment()
    if not token:
        sys.stderr.write("error: GitHub credentials must be provided by GITHUB_TOKEN or GH_TOKEN\n")
        return EXIT_USAGE
    try:
        api = (api_factory or _default_github_api_factory)(token)
    except Exception as exc:  # noqa: BLE001 - credential/client initialisation
        sys.stderr.write(f"error: could not initialise GitHub credentials: {exc}\n")
        return EXIT_USAGE
    env = GithubEnvironment(
        api,
        org=args.org,
        repositories=args.repo,
        exclude_repos=args.exclude_repo,
        include_archived=args.include_archived,
        include_forks=args.include_forks,
    )
    if args.repo:
        try:
            unknown = env.unknown_targets()
        except Exception as exc:  # noqa: BLE001 - API errors are usage failures during targeting
            sys.stderr.write(f"error: could not resolve repository target(s): {exc}\n")
            return EXIT_USAGE
        if unknown:
            sys.stderr.write(f"error: unknown repository target(s): {', '.join(sorted(unknown))}\n")
            return EXIT_USAGE
    targets = {
        "org": args.org,
        "repositories": args.repo,
        "exclude_repos": args.exclude_repo,
        "include_archived": args.include_archived,
        "include_forks": args.include_forks,
        "min_approvals": args.min_approvals,
        "min_severity": Severity(args.min_severity),
        **trivy_options.build_targets(args),
    }
    clients = {
        "github": env,
        "prowler": _prowler_engine(args, {"GITHUB_PERSONAL_ACCESS_TOKEN": token}),
        "trivy": trivy_options.build_engine(args, {"GITHUB_TOKEN": token}),
    }
    with progress_for(args) as progress:
        result = Runner().run(
            checks,
            ScanContext(targets=targets, clients=clients),
            on_progress=progress,
        )
    return _finish_scan(args, result, {check.metadata.engine for check in checks})


def _write_report(args: argparse.Namespace, result: ScanResult, engines: set[str]) -> bool:
    reporter = get_reporter(args.format)
    report = reporter.render(result)
    if args.inline:
        try:
            sys.stdout.write(report)
        except OSError as exc:
            sys.stderr.write(f"error: could not write report to stdout: {exc}\n")
            return False
    else:
        engine = next(iter(engines)) if len(engines) == 1 else ALL if engines else "none"
        output = args.output or Path(
            ".reports",
            f"{engine}-{args.provider}-{datetime.now().astimezone():%y%m%d-%H%M%S}."
            f"{reporter.file_extension}",
        )
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(report, encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"error: could not write report to {output}: {exc}\n")
            return False
        sys.stderr.write(f"Report written to {output}\n")
    return True


def _finish_scan(args: argparse.Namespace, result: ScanResult, engines: set[str]) -> int:
    if args.assessment_policy is not None:
        try:
            result = apply_policy(result, args.assessment_policy)
        except PolicyError as exc:
            sys.stderr.write(f"error: assessment policy: {exc}\n")
            return EXIT_USAGE
    result = refresh_counts(result)
    if args.security_analysis:
        with progress_for(args) as progress:
            if progress is not None:
                progress(0, 0, "Security analysis (local model)")
            analysis = analyze_result(
                result,
                args.analysis_endpoint or os.environ.get("HEIMDALL_ANALYSIS_ENDPOINT"),
                args.analysis_model or os.environ.get("HEIMDALL_ANALYSIS_MODEL"),
            )
        result = replace(result, security_analysis=analysis)
    if not _write_report(args, result, engines):
        return EXIT_INCOMPLETE if result.assessment is not None else EXIT_USAGE
    summary = " ".join(f"{status.value}={count}" for status, count in result.summary().items())
    sys.stderr.write(f"{len(result.checks)} checks, {len(result.findings)} findings: {summary}\n")

    if result.assessment is not None:
        sys.stderr.write(f"Assessment execution: {result.assessment.completeness}\n")
        if result.assessment.completeness == "partial":
            return EXIT_INCOMPLETE
    if args.fail_on != FAIL_ON_NEVER and result.has_failures(Severity(args.fail_on)):
        return EXIT_FINDINGS
    return EXIT_OK


def _scan_all(
    args: argparse.Namespace,
    registry: Registry,
    gcp_api_factory: GcpApiFactory | None,
    github_api_factory: GithubApiFactory | None,
) -> int:
    try:
        checks = select_checks(args, registry)
    except (UnknownCheckError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_USAGE
    result = run_assessment(
        args,
        checks,
        gcp_api_factory or _default_gcp_api_factory,
        github_api_factory or _default_github_api_factory,
    )
    return _finish_scan(args, result, {check.metadata.engine for check in checks})


def main(
    argv: Sequence[str] | None = None,
    registry: Registry | None = None,
    gcp_api_factory: GcpApiFactory | None = None,
    github_api_factory: GithubApiFactory | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    registry = registry if registry is not None else default_registry
    if args.command == "checks":
        return _list_checks(registry, args.provider, args.engine, args.format)
    if not args.security_analysis and (args.analysis_endpoint or args.analysis_model):
        parser.error("--analysis-endpoint and --analysis-model require --security-analysis")
    try:
        args.assessment_policy = load_policy(args.policy) if args.policy is not None else None
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: could not load assessment policy {args.policy}: {exc}\n")
        return EXIT_USAGE
    if args.provider == "gke":
        return _scan_gke(args, registry, gcp_api_factory)
    if args.provider == "github":
        return _scan_github(args, registry, github_api_factory)
    if args.provider == "all":
        return _scan_all(args, registry, gcp_api_factory, github_api_factory)
    return _scan_gcp(args, registry, gcp_api_factory)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
