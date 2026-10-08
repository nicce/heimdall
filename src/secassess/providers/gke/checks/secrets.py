"""GKE secrets checks."""

from __future__ import annotations

from collections.abc import Iterable

from secassess.core import CheckMetadata, Finding, Severity, register
from secassess.providers.gke.checks.base import (
    PROVIDER,
    SCOPE,
    ClusterCheck,
    cis,
    cluster_evidence,
)
from secassess.providers.gke.environment import GkeCluster, GkeEnvironment


@register
class ApplicationLayerEncryption(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.secrets.application_layer_encryption",
        title="Kubernetes Secrets use application-layer encryption",
        description="GKE must encrypt Kubernetes Secrets with a Cloud KMS key.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.3.1"),
        remediation="Enable application-layer secrets encryption with a Cloud KMS key.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        config = cluster.data.get("databaseEncryption", {})
        state = config.get("state")
        key_name = str(config.get("keyName", ""))
        evidence = {**cluster_evidence(cluster), "state": state, "key_name": key_name}
        if state == "ENCRYPTED" and key_name:
            yield self.passed(
                cluster.resource, "Application-layer secrets encryption is active", evidence
            )
        else:
            yield self.failed(
                cluster.resource,
                "Application-layer secrets encryption is not active with a KMS key",
                evidence,
            )
