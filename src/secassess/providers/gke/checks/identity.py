"""GKE identity checks."""

from __future__ import annotations

import re
from collections.abc import Iterable

from secassess.core import CheckMetadata, Finding, Severity, register
from secassess.providers.gcp.api import Json
from secassess.providers.gke.checks.base import (
    PROVIDER,
    SCOPE,
    ClusterCheck,
    NodePoolCheck,
    cis,
    cluster_evidence,
    node_evidence,
)
from secassess.providers.gke.environment import GkeCluster, GkeEnvironment, nested

_DEFAULT_COMPUTE_SA = re.compile(r"^\d+-compute@developer\.gserviceaccount\.com$")


@register
class NoDefaultNodeServiceAccount(NodePoolCheck):
    metadata = CheckMetadata(
        id="gke.identity.no_default_node_service_account",
        title="Node pools use dedicated service accounts",
        description="GKE nodes must not use the Compute Engine default service account.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.2.1"),
        remediation="Assign a dedicated least-privilege service account to each node pool.",
    )

    def evaluate_node_pool(
        self,
        env: GkeEnvironment,
        cluster: GkeCluster,
        pool: Json,
        resource: str,
    ) -> Iterable[Finding]:
        exists, value = nested(pool, "config", "serviceAccount")
        service_account = str(value or "")
        evidence = {**node_evidence(cluster, pool), "service_account": service_account}
        if (
            not exists
            or service_account in {"", "default"}
            or _DEFAULT_COMPUTE_SA.match(service_account)
        ):
            yield self.failed(resource, "Node pool uses the default service account", evidence)
        else:
            yield self.passed(resource, "Node pool uses a dedicated service account", evidence)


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
