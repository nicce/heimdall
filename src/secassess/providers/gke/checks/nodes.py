"""GKE node and lifecycle checks."""

from __future__ import annotations

from collections.abc import Iterable
from typing import ClassVar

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


class _BooleanNodeCheck(NodePoolCheck):
    field_path: ClassVar[tuple[str, ...]]
    evidence_key: ClassVar[str]
    expected: ClassVar[bool] = True
    success_message: ClassVar[str]
    fail_message: ClassVar[str]

    def evaluate_node_pool(
        self,
        env: GkeEnvironment,
        cluster: GkeCluster,
        pool: Json,
        resource: str,
    ) -> Iterable[Finding]:
        exists, value = nested(pool, *self.field_path)
        evidence = {**node_evidence(cluster, pool), self.evidence_key: value}
        if not exists:
            yield self.missing(
                cluster,
                ".".join(self.field_path),
                resource=resource,
                evidence=node_evidence(cluster, pool),
            )
        elif value is self.expected:
            yield self.passed(resource, self.success_message, evidence)
        else:
            yield self.failed(resource, self.fail_message, evidence)


@register
class InsecureKubeletReadonlyPortDisabled(_BooleanNodeCheck):
    metadata = CheckMetadata(
        id="gke.nodes.insecure_kubelet_readonly_port_disabled",
        title="Insecure kubelet read-only port is disabled",
        description="Every node pool must disable the unauthenticated kubelet read-only port.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("3.2.4"),
        remediation="Disable the insecure kubelet read-only port on every node pool.",
    )
    field_path = ("config", "insecureKubeletReadonlyPortEnabled")
    evidence_key = "insecure_kubelet_readonly_port_enabled"
    expected = False
    success_message = "Insecure kubelet read-only port is disabled"
    fail_message = "Insecure kubelet read-only port is enabled"


@register
class CosContainerd(NodePoolCheck):
    metadata = CheckMetadata(
        id="gke.nodes.cos_containerd",
        title="Node pools use COS_CONTAINERD",
        description="Every GKE node pool must use the Container-Optimized OS containerd image.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.5.1"),
        remediation="Migrate node pools to the COS_CONTAINERD image type.",
    )

    def evaluate_node_pool(
        self,
        env: GkeEnvironment,
        cluster: GkeCluster,
        pool: Json,
        resource: str,
    ) -> Iterable[Finding]:
        exists, image_type = nested(pool, "config", "imageType")
        evidence = {**node_evidence(cluster, pool), "image_type": image_type}
        if not exists:
            yield self.missing(
                cluster,
                "config.imageType",
                resource=resource,
                evidence=node_evidence(cluster, pool),
            )
        elif image_type == "COS_CONTAINERD":
            yield self.passed(resource, "Node pool uses COS_CONTAINERD", evidence)
        else:
            yield self.failed(resource, "Node pool does not use COS_CONTAINERD", evidence)


@register
class AutoRepairEnabled(_BooleanNodeCheck):
    metadata = CheckMetadata(
        id="gke.nodes.auto_repair_enabled",
        title="Node auto-repair is enabled",
        description="Every GKE node pool must enable automatic repair.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.5.2"),
        remediation="Enable node auto-repair on every node pool.",
    )
    field_path = ("management", "autoRepair")
    evidence_key = "auto_repair"
    success_message = "Node auto-repair is enabled"
    fail_message = "Node auto-repair is disabled"


@register
class AutoUpgradeEnabled(_BooleanNodeCheck):
    metadata = CheckMetadata(
        id="gke.nodes.auto_upgrade_enabled",
        title="Node auto-upgrade is enabled",
        description="Every GKE node pool must enable automatic upgrades.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.5.3"),
        remediation="Enable node auto-upgrade on every node pool.",
    )
    field_path = ("management", "autoUpgrade")
    evidence_key = "auto_upgrade"
    success_message = "Node auto-upgrade is enabled"
    fail_message = "Node auto-upgrade is disabled"


@register
class ReleaseChannelEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.cluster.release_channel_enabled",
        title="Cluster is enrolled in a release channel",
        description="GKE must manage cluster versions through a named release channel.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.5.4"),
        remediation="Enroll the cluster in an appropriate GKE release channel.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        channel = cluster.data.get("releaseChannel", {}).get("channel")
        evidence = {**cluster_evidence(cluster), "release_channel": channel}
        if channel and channel != "UNSPECIFIED":
            yield self.passed(
                cluster.resource, "Cluster is enrolled in a release channel", evidence
            )
        else:
            yield self.failed(
                cluster.resource, "Cluster is not enrolled in a release channel", evidence
            )


@register
class ShieldedNodesEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.nodes.shielded_nodes_enabled",
        title="Shielded GKE Nodes are enabled",
        description="The cluster must enable Shielded GKE Nodes.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.5.5"),
        remediation="Enable Shielded GKE Nodes on the cluster.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        exists, enabled = nested(cluster.data, "shieldedNodes", "enabled")
        evidence = {**cluster_evidence(cluster), "shielded_nodes_enabled": enabled}
        if not exists:
            yield self.missing(cluster, "shieldedNodes.enabled")
        elif enabled is True:
            yield self.passed(cluster.resource, "Shielded GKE Nodes are enabled", evidence)
        else:
            yield self.failed(cluster.resource, "Shielded GKE Nodes are disabled", evidence)


@register
class IntegrityMonitoringEnabled(_BooleanNodeCheck):
    metadata = CheckMetadata(
        id="gke.nodes.integrity_monitoring_enabled",
        title="Shielded node integrity monitoring is enabled",
        description="Every node pool must enable Shielded VM integrity monitoring.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.5.6"),
        remediation="Enable integrity monitoring on every node pool.",
    )
    field_path = ("config", "shieldedInstanceConfig", "enableIntegrityMonitoring")
    evidence_key = "integrity_monitoring"
    success_message = "Integrity monitoring is enabled"
    fail_message = "Integrity monitoring is disabled"


@register
class SecureBootEnabled(_BooleanNodeCheck):
    metadata = CheckMetadata(
        id="gke.nodes.secure_boot_enabled",
        title="Shielded node Secure Boot is enabled",
        description="Every node pool must enable Shielded VM Secure Boot.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.5.7"),
        remediation="Enable Secure Boot on every node pool.",
    )
    field_path = ("config", "shieldedInstanceConfig", "enableSecureBoot")
    evidence_key = "secure_boot"
    success_message = "Secure Boot is enabled"
    fail_message = "Secure Boot is disabled"
