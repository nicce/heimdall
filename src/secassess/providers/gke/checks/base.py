"""Shared helpers for GKE checks."""

from __future__ import annotations

from abc import abstractmethod
from collections.abc import Callable, Iterable, Iterator, Mapping
from functools import partial
from typing import Any

from secassess.core import Check, Finding, Reference, ScanContext
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.errors import ApiDisabledError, GcpApiError
from secassess.providers.gke.environment import GkeCluster, GkeEnvironment

CIS_GKE_URL = "https://www.cisecurity.org/benchmark/kubernetes"
CIS_GKE_VERSION = "1.6.0"
GKE_HARDENING_URL = "https://cloud.google.com/kubernetes-engine/docs/how-to/hardening-your-cluster"
GKE_SECURITY_POSTURE_URL = (
    "https://cloud.google.com/kubernetes-engine/docs/concepts/about-security-posture-dashboard"
)
PROVIDER = "gke"
SCOPE = "cluster"


def cis(control_id: str) -> tuple[Reference, ...]:
    return (
        Reference(
            "CIS GKE",
            control_id,
            version=CIS_GKE_VERSION,
            url=CIS_GKE_URL,
        ),
    )


def hardening(control_id: str) -> tuple[Reference, ...]:
    return (
        Reference(
            "Google GKE hardening guide",
            control_id,
            url=GKE_HARDENING_URL,
        ),
    )


class GkeCheck(Check):
    def env(self, context: ScanContext) -> GkeEnvironment:
        env: GkeEnvironment = context.client("gke")
        return env

    def guarded(
        self,
        resource: str,
        evaluate: Callable[[], Iterable[Finding]],
        *,
        evidence: Mapping[str, Any] | None = None,
    ) -> list[Finding]:
        try:
            return list(evaluate())
        except ApiDisabledError as exc:
            return [self.skipped(resource, f"API disabled: {exc}", evidence)]
        except GcpApiError as exc:
            return [self.error(resource, f"{type(exc).__name__}: {exc}", evidence)]

    def per_cluster(
        self,
        context: ScanContext,
        evaluate: Callable[[GkeEnvironment, GkeCluster], Iterable[Finding]],
    ) -> Iterator[Finding]:
        env = self.env(context)
        for project_id in env.projects:
            project_resource = f"projects/{project_id}"

            def project_findings(project_id: str = project_id) -> Iterator[Finding]:
                for cluster in env.clusters(project_id):
                    yield from self.guarded(
                        cluster.resource,
                        partial(evaluate, env, cluster),
                        evidence=cluster_evidence(cluster),
                    )

            yield from self.guarded(project_resource, project_findings)

    def missing(
        self,
        cluster: GkeCluster,
        field: str,
        *,
        resource: str | None = None,
        evidence: Mapping[str, Any] | None = None,
    ) -> Finding:
        values = {**cluster_evidence(cluster), **(evidence or {}), "missing_field": field}
        return self.skipped(
            resource or cluster.resource,
            f"Required API field {field!r} is unavailable",
            values,
        )


class ClusterCheck(GkeCheck):
    def run(self, context: ScanContext) -> Iterable[Finding]:
        yield from self.per_cluster(context, self.evaluate_cluster)

    @abstractmethod
    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        """Evaluate one GKE cluster."""


class NodePoolCheck(GkeCheck):
    def run(self, context: ScanContext) -> Iterable[Finding]:
        yield from self.per_cluster(context, self._evaluate_cluster)

    def _evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        pools = env.node_pools(cluster)
        if not pools:
            if cluster.mode == "AUTOPILOT":
                yield self.skipped(
                    cluster.resource,
                    "Node configuration is managed by Autopilot and is not exposed",
                    cluster_evidence(cluster),
                )
            else:
                yield self.skipped(
                    cluster.resource,
                    "No node pools were returned by the Container API",
                    cluster_evidence(cluster),
                )
            return
        for pool in pools:
            name = str(pool.get("name", ""))
            resource = f"{cluster.resource}/nodePools/{name or 'unknown'}"
            yield from self.evaluate_node_pool(env, cluster, pool, resource)

    @abstractmethod
    def evaluate_node_pool(
        self,
        env: GkeEnvironment,
        cluster: GkeCluster,
        pool: Json,
        resource: str,
    ) -> Iterable[Finding]:
        """Evaluate one node pool."""


def cluster_evidence(cluster: GkeCluster) -> dict[str, str]:
    return {"mode": cluster.mode, "location": cluster.location}


def node_evidence(cluster: GkeCluster, pool: Json) -> dict[str, str]:
    return {**cluster_evidence(cluster), "node_pool": str(pool.get("name", ""))}
