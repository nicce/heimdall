"""GKE identity checks."""

from __future__ import annotations

from collections.abc import Iterable

from heimdall.core import CheckMetadata, Finding, Severity, register
from heimdall.providers.gcp.api import Json
from heimdall.providers.gke.checks.base import (
    PROVIDER,
    SCOPE,
    ClusterCheck,
    NodePoolCheck,
    cis,
    cluster_evidence,
    node_evidence,
)
from heimdall.providers.gke.environment import GkeCluster, GkeEnvironment, nested


@register
class WorkloadIdentityEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.identity.workload_identity_enabled",
        title="Workload Identity Federation for GKE is enabled",
        description="The cluster must use its project workload identity pool.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.2.2"),
        remediation="Enable Workload Identity Federation for GKE.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        workload_pool = str(cluster.data.get("workloadIdentityConfig", {}).get("workloadPool", ""))
        expected = f"{cluster.project_id}.svc.id.goog"
        evidence = {
            **cluster_evidence(cluster),
            "workload_pool": workload_pool,
            "expected_workload_pool": expected,
        }
        if workload_pool == expected:
            yield self.passed(cluster.resource, "Workload Identity Federation is enabled", evidence)
        else:
            yield self.failed(
                cluster.resource,
                "Cluster is not configured with its project workload identity pool",
                evidence,
            )


@register
class MetadataServerEnabled(NodePoolCheck):
    metadata = CheckMetadata(
        id="gke.identity.metadata_server_enabled",
        title="GKE metadata server is enabled",
        description="Every node pool must use the GKE metadata server.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.4.1"),
        remediation="Set workload metadata mode to GKE_METADATA on every node pool.",
    )

    def evaluate_node_pool(
        self,
        env: GkeEnvironment,
        cluster: GkeCluster,
        pool: Json,
        resource: str,
    ) -> Iterable[Finding]:
        exists, value = nested(pool, "config", "workloadMetadataConfig", "mode")
        evidence = {**node_evidence(cluster, pool), "metadata_mode": value}
        if not exists:
            yield self.missing(
                cluster,
                "config.workloadMetadataConfig.mode",
                resource=resource,
                evidence=node_evidence(cluster, pool),
            )
        elif value == "GKE_METADATA":
            yield self.passed(resource, "GKE metadata server is enabled", evidence)
        else:
            yield self.failed(resource, "GKE metadata server is not enabled", evidence)
