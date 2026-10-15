"""Checks that run Prowler and normalise its results.

Each check runs the external scanner once and yields one finding per Prowler result, so the set
of findings follows the installed Prowler version rather than a fixed catalog.
"""

from __future__ import annotations

from abc import abstractmethod
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from secassess.core.check import Check, CheckMetadata, ScanContext, SkipCheck
from secassess.core.models import Finding, Reference, Severity
from secassess.core.registry import register
from secassess.engines import PROWLER
from secassess.engines.prowler.parser import RecordFilter, parse_records, record_cluster
from secassess.engines.prowler.runner import (
    TESTED_VERSION_PREFIX,
    ProwlerEngine,
    ProwlerExecutionError,
    ProwlerUnavailableError,
)

PROWLER_REFERENCE = Reference(
    "Prowler", "Prowler CLI", url="https://github.com/prowler-cloud/prowler"
)
NO_KUBE_CONTEXT = (
    "No Kubernetes context given. Pass --kube-context (repeatable) with a kubeconfig context "
    "that can reach the cluster to assess RBAC and pod security in-cluster."
)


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
            raise SkipCheck(NO_KUBE_CONTEXT)
        return [
            Invocation("kubernetes", f"kubernetes/{name}", ["--context", name])
            for name in kube_contexts
        ]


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

    def invocations(self, context: ScanContext) -> list[Invocation]:
        org: str | None = context.targets.get("org")
        repositories: Sequence[str] = context.targets.get("repositories", ())
        # Prowler's zizmor integration misreads current zizmor JSON and reports PASS; the
        # analyzers engine covers workflows instead.
        arguments: list[str] = ["--no-github-actions"]
        if org:
            arguments += ["--organization", org]
        if repositories:
            arguments += ["--repository", *repositories]
        if len(arguments) == 1:
            raise SkipCheck("No organisation or repository in scope")
        return [Invocation("github", "github", arguments)]


def _cluster_filter(targets: Iterable[str]) -> RecordFilter | None:
    wanted = frozenset(targets)
    if not wanted:
        return None

    def keep(record: Mapping[str, Any]) -> bool:
        return record_cluster(record) in wanted

    return keep
