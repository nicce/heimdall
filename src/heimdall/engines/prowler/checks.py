"""Checks that run Prowler and normalise its results.

Each check runs the external scanner once and yields one finding per Prowler result, so the set
of findings follows the installed Prowler version rather than a fixed catalog.
"""

from __future__ import annotations

from abc import abstractmethod
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from heimdall.core.check import Check, CheckMetadata, ScanContext, SkipCheck
from heimdall.core.models import Finding, Reference, Severity, Status
from heimdall.core.registry import register
from heimdall.engines import PROWLER
from heimdall.engines.prowler.kubeconfig import (
    credentials_command,
    gke_context_names,
    match_contexts,
)
from heimdall.engines.prowler.parser import (
    RecordFilter,
    parse_records,
    record_cluster,
    record_cluster_name,
)
from heimdall.engines.prowler.runner import (
    TESTED_VERSION_PREFIX,
    ProwlerEngine,
    ProwlerExecutionError,
    ProwlerUnavailableError,
)
from heimdall.providers.github.errors import FeatureUnavailableError, GithubApiError

PROWLER_REFERENCE = Reference(
    "Prowler", "Prowler CLI", url="https://github.com/prowler-cloud/prowler"
)
GITHUB_MFA_CHECK_ID = "prowler.github.organization_members_mfa_required"
MAX_LISTED_CLUSTERS = 5


@dataclass(frozen=True, slots=True)
class Invocation:
    """One ``prowler <provider> <arguments>`` run."""

    provider: str
    resource: str
    arguments: Sequence[str]
    keep: RecordFilter | None = None


class ProwlerCheck(Check):
    """Base class: builds invocations, runs them and normalises the records."""

    @abstractmethod
    def invocations(self, context: ScanContext) -> list[Invocation]: ...

    def run(self, context: ScanContext) -> Iterable[Finding]:
        engine: ProwlerEngine = context.client(PROWLER)
        min_severity: Severity = context.targets.get("min_severity", Severity.INFO)
        try:
            version = engine.version()
        except ProwlerUnavailableError as exc:
            raise SkipCheck(str(exc)) from exc
        except ProwlerExecutionError as exc:
            yield self.error("prowler", str(exc))
            return
        if not version.startswith(TESTED_VERSION_PREFIX):
            yield self.warn(
                "prowler",
                f"Prowler {version} is not the tested version ({TESTED_VERSION_PREFIX}x); "
                "results may be incomplete or misparsed",
                {"engine": PROWLER, "engine_version": version},
            )
        for invocation in self.invocations(context):
            try:
                result = engine.scan(invocation.provider, invocation.arguments)
            except ProwlerExecutionError as exc:
                yield self.error(invocation.resource, str(exc))
                continue
            if result.has_error_diagnostics:
                yield self.error(
                    invocation.resource,
                    "Prowler emitted error-level diagnostics during this invocation. "
                    "Affected checks and resources are not identified; manually review this "
                    "scope. Diagnostic text is withheld.",
                    {"engine": PROWLER, "engine_version": result.version},
                )
            yield from parse_records(
                result.records,
                version=result.version,
                fallback_check_id=self.metadata.id,
                min_severity=min_severity,
                keep=invocation.keep,
            )


def _gcp_arguments(projects: Iterable[str]) -> list[str]:
    return ["--project-id", *projects]


@register
class ProwlerGcpScan(ProwlerCheck):
    metadata = CheckMetadata(
        id="prowler.gcp.scan",
        title="Prowler Google Cloud scan",
        description=(
            "Runs Prowler's read-only Google Cloud checks against the projects in scope and "
            "reports one finding per Prowler result (prowler.gcp.<prowler_check_id>)."
        ),
        provider="gcp",
        scope="scan",
        severity=Severity.INFO,
        references=(PROWLER_REFERENCE,),
        remediation="See the remediation reported on each finding.",
        engine=PROWLER,
        finding_prefix="prowler.gcp",
    )

    def invocations(self, context: ScanContext) -> list[Invocation]:
        projects = [project.id for project in context.client("gcp").projects()]
        if not projects:
            raise SkipCheck("No active projects in scope")
        return [Invocation("gcp", "gcp", _gcp_arguments(projects))]


@register
class ProwlerGkeApiScan(ProwlerCheck):
    metadata = CheckMetadata(
        id="prowler.gke.cluster_scan",
        title="Prowler GKE cluster configuration scan",
        description=(
            "Runs Prowler's read-only GKE service checks (cluster and node-pool configuration "
            "through Google Cloud APIs) against the projects in scope."
        ),
        provider="gke",
        scope="scan",
        severity=Severity.INFO,
        references=(PROWLER_REFERENCE,),
        remediation="See the remediation reported on each finding.",
        engine=PROWLER,
        finding_prefix="prowler.gcp",
    )

    def invocations(self, context: ScanContext) -> list[Invocation]:
        env = context.client("gke")
        keep = _cluster_filter(env.cluster_targets)
        arguments = ["--service", "gke", *_gcp_arguments(env.projects)]
        return [Invocation("gcp", "gke", arguments, keep)]


@register
class ProwlerKubernetesScan(ProwlerCheck):
    metadata = CheckMetadata(
        id="prowler.gke.in_cluster_scan",
        title="Prowler in-cluster Kubernetes scan",
        description=(
            "Runs Prowler's Kubernetes provider (RBAC, pod security, API server and kubelet "
            "settings) through the given kubeconfig contexts. Read-only."
        ),
        provider="gke",
        scope="scan",
        severity=Severity.INFO,
        references=(PROWLER_REFERENCE,),
        remediation="See the remediation reported on each finding.",
        engine=PROWLER,
        finding_prefix="prowler.kubernetes",
    )

    def invocations(self, context: ScanContext) -> list[Invocation]:
        kube_contexts: Sequence[str] = context.targets.get("kube_contexts", ())
        if not kube_contexts:
            kube_contexts = self._discover(context)
        return [
            Invocation("kubernetes", f"kubernetes/{name}", ["--context", name])
            for name in kube_contexts
        ]

    @staticmethod
    def _discover(context: ScanContext) -> list[str]:
        env = context.client("gke")
        clusters = [
            (cluster.project_id, cluster.location, cluster.name)
            for project_id in env.projects
            for cluster in env.clusters(project_id)
        ]
        if not clusters:
            raise SkipCheck("No GKE clusters in scope for an in-cluster scan")
        matched, missing = match_contexts(clusters, gke_context_names())
        if matched:
            return matched
        raise SkipCheck(_no_context_message(missing))


@register
class ProwlerGithubScan(ProwlerCheck):
    metadata = CheckMetadata(
        id="prowler.github.scan",
        title="Prowler GitHub scan",
        description=(
            "Runs Prowler's read-only GitHub checks (organisation and repository settings, "
            "branch protection, secret scanning and workflow analysis through zizmor) for the "
            "organisation and repositories in scope."
        ),
        provider="github",
        scope="scan",
        severity=Severity.INFO,
        references=(PROWLER_REFERENCE,),
        remediation="See the remediation reported on each finding.",
        engine=PROWLER,
        finding_prefix="prowler.github",
    )

    def run(self, context: ScanContext) -> Iterable[Finding]:
        findings = list(super().run(context))
        org = context.targets.get("org")
        if (
            isinstance(org, str)
            and org
            and not any(
                finding.check_id == GITHUB_MFA_CHECK_ID
                and str(finding.evidence.get("resource_name", "")).casefold() == org.casefold()
                for finding in findings
            )
        ):
            github_env = context.client("github")
            try:
                org_settings = github_env.api.get_org(org)
            except FeatureUnavailableError:
                findings.append(
                    _github_mfa_availability(
                        org,
                        Status.SKIPPED,
                        "GitHub does not expose the organization MFA setting; verify it manually.",
                    )
                )
            except GithubApiError as exc:
                findings.append(
                    _github_mfa_availability(
                        org,
                        Status.ERROR,
                        "Could not read the organization MFA setting "
                        f"({type(exc).__name__}); verify access and review manually.",
                    )
                )
            else:
                if not isinstance(org_settings.get("two_factor_requirement_enabled"), bool):
                    findings.append(
                        _github_mfa_availability(
                            org,
                            Status.SKIPPED,
                            "GitHub did not return the organization MFA setting; "
                            "verify it manually.",
                        )
                    )
        yield from findings

    def invocations(self, context: ScanContext) -> list[Invocation]:
        org: str | None = context.targets.get("org")
        repositories: Sequence[str] = context.targets.get("repositories", ())
        # Prowler's zizmor integration misreads current zizmor JSON and reports PASS; the
        # analyzers engine covers workflows instead.
        arguments: list[str] = ["--no-github-actions"]
        if context.targets.get("resolved_repositories"):
            if not repositories:
                if org:
                    return [
                        Invocation(
                            "github",
                            "github",
                            [*arguments, "--service", "organization", "--organization", org],
                        )
                    ]
                raise SkipCheck("No repositories in resolved scope")
            if org:
                arguments += ["--organization", org]
            return [
                Invocation(
                    "github",
                    "github",
                    [
                        *arguments,
                        "--repository",
                        *repositories,
                    ],
                )
            ]
        if org:
            arguments += ["--organization", org]
        if repositories:
            arguments += ["--repository", *repositories]
        if len(arguments) == 1:
            raise SkipCheck("No organisation or repository in scope")
        return [Invocation("github", "github", arguments)]


def _github_mfa_availability(org: str, status: Status, message: str) -> Finding:
    return Finding(
        check_id=GITHUB_MFA_CHECK_ID,
        status=status,
        severity=Severity.INFO,
        resource=f"orgs/{org}",
        message=message,
        references=(Reference("Prowler", "organization_members_mfa_required"),),
        evidence={"engine": PROWLER, "source": "github_org_api"},
        engine=PROWLER,
        provider="github",
    )


def _no_context_message(missing: Sequence[tuple[str, str, str]]) -> str:
    shown = [credentials_command(*cluster) for cluster in missing[:MAX_LISTED_CLUSTERS]]
    more = len(missing) - len(shown)
    lines = [
        "No kubeconfig context found for the GKE clusters in scope, so RBAC and pod security "
        "were not assessed in-cluster. Create one with:",
        *shown,
    ]
    if more > 0:
        lines.append(f"(and {more} more)")
    lines.append("or pass --kube-context CONTEXT; use --no-in-cluster to skip this scan.")
    return "\n".join(lines)


def _cluster_filter(targets: Iterable[str]) -> RecordFilter | None:
    wanted = frozenset(targets)
    if not wanted:
        return None

    def keep(record: Mapping[str, Any]) -> bool:
        return record_cluster(record) in wanted or record_cluster_name(record) in wanted

    return keep
