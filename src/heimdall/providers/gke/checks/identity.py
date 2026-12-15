"""GKE identity checks."""

from __future__ import annotations

import re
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

_COMPUTE_DEFAULT_SERVICE_ACCOUNT = re.compile(
    r"[0-9]+-compute@developer\.gserviceaccount\.com",
    re.IGNORECASE,
)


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


@register
class NodePoolServiceAccountNotDefault(NodePoolCheck):
    metadata = CheckMetadata(
        id="gke.identity.node_pool_service_account_not_default",
        title="Node pools do not use the Compute Engine default service account",
        description=(
            "Every exposed node pool must use an explicitly configured service account "
            "other than the Compute Engine default."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.2.1"),
        remediation="Configure each node pool with a dedicated least-privilege service account.",
    )

    def evaluate_node_pool(
        self,
        env: GkeEnvironment,
        cluster: GkeCluster,
        pool: Json,
        resource: str,
    ) -> Iterable[Finding]:
        exists, value = nested(pool, "config", "serviceAccount")
        if not exists or value is None:
            yield self.failed(
                resource,
                "Node pool defaults to the Compute Engine service account",
                {**node_evidence(cluster, pool), "service_account_type": "omitted"},
            )
            return
        if not isinstance(value, str):
            yield self.missing(
                cluster,
                "config.serviceAccount",
                resource=resource,
                evidence=node_evidence(cluster, pool),
            )
            return

        service_account = value.strip()
        if not service_account or service_account.casefold() == "default":
            account_type = "default"
        elif _COMPUTE_DEFAULT_SERVICE_ACCOUNT.fullmatch(service_account):
            account_type = "compute_engine_default"
        else:
            account_type = "custom"

        evidence = {**node_evidence(cluster, pool), "service_account_type": account_type}
        if account_type == "custom":
            yield self.passed(resource, "Node pool uses a configured service account", evidence)
        else:
            yield self.failed(
                resource,
                "Node pool uses the Compute Engine default service account",
                evidence,
            )
