"""Checks that run Trivy for image, repository and workload content scanning.

Each check yields one finding per vulnerability, secret, misconfiguration or license that Trivy
reports. Trivy is only run as a subprocess (``image``, ``repo`` and ``config``); ``trivy k8s`` is
deliberately not used, workloads are read through the Kubernetes API instead.
"""

from __future__ import annotations

import tempfile
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from heimdall.core.check import Check, CheckMetadata, ScanContext, SkipCheck
from heimdall.core.models import Finding, Reference, Severity
from heimdall.core.registry import register
from heimdall.engines import TRIVY
from heimdall.engines.prowler.kubeconfig import gke_context_names, match_contexts
from heimdall.engines.trivy.parser import parse_report
from heimdall.engines.trivy.runner import (
    TESTED_VERSION,
    TrivyEngine,
    TrivyExecutionError,
    TrivyUnavailableError,
)
from heimdall.engines.trivy.workloads import (
    KubeWorkloadReader,
    WorkloadError,
    write_manifests,
)

TRIVY_REFERENCE = Reference("Trivy", "Trivy CLI", url="https://github.com/aquasecurity/trivy")
WORKLOAD_READER_CLIENT = "trivy_workloads"
DEFAULT_MIN_VULN_SEVERITY = Severity.HIGH
REPO_URL = "https://github.com/{}"


def severity_arguments(minimum: Severity) -> list[str]:
    """``--severity`` list for Trivy; INFO means no filtering (UNKNOWN is included)."""
    names = [s.value for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)]
    selected = [name for name in names if Severity(name) >= minimum]
    if minimum <= Severity.INFO:
        selected.append("UNKNOWN")
    return ["--severity", ",".join(selected)]


class TrivyCheck(Check):
    """Base class: validates the engine, runs scans and normalises the reports."""

    def preflight(self, context: ScanContext) -> tuple[TrivyEngine, str] | Finding:
        engine: TrivyEngine = context.client(TRIVY)
        try:
            version = engine.version()
        except TrivyUnavailableError as exc:
            raise SkipCheck(str(exc)) from exc
        except TrivyExecutionError as exc:
            return self.error("trivy", str(exc))
        return engine, version

    def version_warning(self, version: str) -> Finding | None:
        if version == TESTED_VERSION:
            return None
        return self.warn(
            "trivy",
            f"Trivy {version} is not the tested version ({TESTED_VERSION}); "
            "results may be incomplete or misparsed",
            {"engine": TRIVY, "engine_version": version},
        )

    @staticmethod
    def filters(context: ScanContext) -> dict[str, Any]:
        return {
            "min_vuln_severity": context.targets.get(
                "min_vuln_severity", DEFAULT_MIN_VULN_SEVERITY
            ).value,
            "ignore_unfixed": bool(context.targets.get("ignore_unfixed", False)),
        }

    def content_arguments(self, context: ScanContext, scanners: str) -> list[str]:
        minimum: Severity = context.targets.get("min_vuln_severity", DEFAULT_MIN_VULN_SEVERITY)
        arguments = [
            "--scanners",
            scanners,
            "--list-all-pkgs=false",
            *severity_arguments(minimum),
        ]
        if context.targets.get("ignore_unfixed"):
            arguments.append("--ignore-unfixed")
        return arguments

    def scan_artifact(  # noqa: PLR0913, PLR0917 - one call site per command
        self,
        engine: TrivyEngine,
        command: str,
        target: str,
        arguments: Sequence[str],
        artifact: str,
        filters: dict[str, Any],
    ) -> Iterable[Finding]:
        try:
            result = engine.scan(command, target, arguments)
        except TrivyExecutionError as exc:
            yield self.error(artifact, str(exc))
            return
        findings = parse_report(
            result.report,
            version=result.version,
            artifact=artifact,
            fallback_check_id=self.metadata.id,
            filters=filters,
        )
        if findings:
            yield from findings
        else:
            yield self.passed(
                artifact,
                "Trivy reported no findings",
                {"engine": TRIVY, "engine_version": result.version, **filters},
            )


def _kube_contexts(context: ScanContext) -> list[str]:
    explicit: Sequence[str] = context.targets.get("kube_contexts", ())
    if explicit:
        return list(explicit)
    env = context.clients.get("gke")
    if env is None:
        return []
    clusters = [
        (cluster.project_id, cluster.location, cluster.name)
        for project_id in env.projects
        for cluster in env.clusters(project_id)
    ]
    return match_contexts(clusters, gke_context_names())[0]


def _reader(context: ScanContext) -> Any:
    return context.clients.get(WORKLOAD_READER_CLIENT) or KubeWorkloadReader()


@register
class TrivyImageScan(TrivyCheck):
    metadata = CheckMetadata(
        id="trivy.image.scan",
        title="Trivy container image scan",
        description=(
            "Scans container images (given with --image or running in the GKE clusters in "
            "scope) for vulnerabilities and embedded secrets, one finding per result "
            "(trivy.<scanner>.<id>). Images are pulled from the registry, never into a daemon."
        ),
        provider="gke",
        scope="scan",
        severity=Severity.INFO,
        references=(TRIVY_REFERENCE,),
        remediation="See the remediation reported on each finding.",
        engine=TRIVY,
        finding_prefix="trivy",
    )

    def run(self, context: ScanContext) -> Iterable[Finding]:
        images: list[str] = list(context.targets.get("images", ()))
        errors: list[Finding] = []
        if context.targets.get("in_cluster", True):
            for kube_context in _kube_contexts(context):
                try:
                    images += _reader(context).read(kube_context).images
                except WorkloadError as exc:
                    errors.append(self.error(f"kubernetes/{kube_context}", str(exc)))
        images = list(dict.fromkeys(images))
        if not images and not errors:
            raise SkipCheck(
                "No images in scope: pass --image IMAGE or provide a kubeconfig context "
                "for the GKE clusters"
            )
        yield from errors
        if not images:
            return
        prepared = self.preflight(context)
        if isinstance(prepared, Finding):
            yield prepared
            return
        engine, version = prepared
        warning = self.version_warning(version)
        if warning:
            yield warning
        arguments = [*self.content_arguments(context, "vuln,secret"), "--image-src", "remote"]
        filters = self.filters(context)
        for image in images:
            yield from self.scan_artifact(engine, "image", image, arguments, image, filters)


@register
class TrivyRepoScan(TrivyCheck):
    metadata = CheckMetadata(
        id="trivy.repo.scan",
        title="Trivy repository scan",
        description=(
            "Scans GitHub repositories (given with --repo, or the whole organisation with "
            "--scan-all-repos) for vulnerable dependencies, secrets and misconfiguration."
        ),
        provider="github",
        scope="scan",
        severity=Severity.INFO,
        references=(TRIVY_REFERENCE,),
        remediation="See the remediation reported on each finding.",
        engine=TRIVY,
        finding_prefix="trivy",
    )

    def run(self, context: ScanContext) -> Iterable[Finding]:
        requested = context.targets.get("explicit_repositories", ())
        scan_all = bool(context.targets.get("scan_all_repos"))
        if not requested and not scan_all:
            raise SkipCheck(
                "Repository content scanning needs --repo OWNER/NAME or --scan-all-repos"
            )
        names = [repo.full_name for repo in context.client("github").repositories()]
        if not names:
            raise SkipCheck("No repositories in resolved scope")
        prepared = self.preflight(context)
        if isinstance(prepared, Finding):
            yield prepared
            return
        engine, version = prepared
        warning = self.version_warning(version)
        if warning:
            yield warning
        scanners = "vuln,secret,misconfig"
        if context.targets.get("scan_licenses"):
            scanners += ",license"
        arguments = self.content_arguments(context, scanners)
        if context.targets.get("scan_licenses"):
            arguments.append("--license-full")
        filters = self.filters(context)
        for name in names:
            url = REPO_URL.format(name)
            yield from self.scan_artifact(engine, "repo", url, arguments, url, filters)


@register
class TrivyWorkloadConfigScan(TrivyCheck):
    metadata = CheckMetadata(
        id="trivy.workload.config_scan",
        title="Trivy workload manifest scan",
        description=(
            "Exports the workload objects (Pod, Deployment, StatefulSet, DaemonSet, Job, "
            "CronJob) of the GKE clusters in scope through the Kubernetes API and scans them "
            "for misconfiguration. Secrets and ConfigMaps are never read."
        ),
        provider="gke",
        scope="scan",
        severity=Severity.INFO,
        references=(TRIVY_REFERENCE,),
        remediation="See the remediation reported on each finding.",
        engine=TRIVY,
        finding_prefix="trivy",
    )

    def run(self, context: ScanContext) -> Iterable[Finding]:
        kube_contexts = _kube_contexts(context)
        if not kube_contexts:
            raise SkipCheck(
                "No kubeconfig context found for the GKE clusters in scope; "
                "pass --kube-context CONTEXT or use --no-in-cluster to skip this scan"
            )
        prepared = self.preflight(context)
        if isinstance(prepared, Finding):
            yield prepared
            return
        engine, version = prepared
        warning = self.version_warning(version)
        if warning:
            yield warning
        filters = {"engine": TRIVY}
        for kube_context in kube_contexts:
            artifact = f"kubernetes/{kube_context}"
            try:
                snapshot = _reader(context).read(kube_context)
            except WorkloadError as exc:
                yield self.error(artifact, str(exc))
                continue
            with tempfile.TemporaryDirectory(prefix="heimdall-workloads-") as tmp:
                if not write_manifests(snapshot.manifests, Path(tmp)):
                    yield self.passed(artifact, "No workloads found", filters)
                    continue
                yield from self.scan_artifact(engine, "config", tmp, [], artifact, {})
