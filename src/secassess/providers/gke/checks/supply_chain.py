"""GKE software supply-chain checks."""

from __future__ import annotations

from collections.abc import Iterable

from secassess.core import CheckMetadata, Finding, Severity, register
from secassess.providers.gke.checks.base import (
    PROVIDER,
    SCOPE,
    ClusterCheck,
    cluster_evidence,
    hardening,
)
from secassess.providers.gke.environment import GkeCluster, GkeEnvironment


@register
class BinaryAuthorizationEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.supply_chain.binary_authorization_enabled",
        title="Binary Authorization is enabled",
        description="GKE must enforce Binary Authorization during workload admission.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=hardening("Binary Authorization"),
        remediation="Enable Binary Authorization and configure an appropriate policy.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        config = cluster.data.get("binaryAuthorization", {})
        evaluation_mode = config.get("evaluationMode")
        legacy_enabled = config.get("enabled")
        enabled = legacy_enabled is True or evaluation_mode in {
            "PROJECT_SINGLETON_POLICY_ENFORCE",
            "POLICY_BINDINGS",
        }
        evidence = {
            **cluster_evidence(cluster),
            "evaluation_mode": evaluation_mode,
            "enabled": legacy_enabled,
        }
        if enabled:
            yield self.passed(cluster.resource, "Binary Authorization is enabled", evidence)
        else:
            yield self.failed(cluster.resource, "Binary Authorization is not enabled", evidence)
