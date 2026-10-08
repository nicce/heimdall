"""GKE built-in security feature checks."""

from __future__ import annotations

from collections.abc import Iterable

from secassess.core import CheckMetadata, Finding, Reference, Severity, register
from secassess.providers.gke.checks.base import (
    GKE_SECURITY_POSTURE_URL,
    PROVIDER,
    SCOPE,
    ClusterCheck,
    cluster_evidence,
)
from secassess.providers.gke.environment import GkeCluster, GkeEnvironment, nested


@register
class SecurityPostureEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.security.posture_enabled",
        title="GKE security posture scanning is enabled",
        description="The cluster must enable the built-in GKE security posture capability.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=(
            Reference(
                "Google GKE security posture",
                "mode",
                url=GKE_SECURITY_POSTURE_URL,
            ),
        ),
        remediation="Enable the GKE security posture feature for the cluster.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        exists, mode = nested(cluster.data, "securityPostureConfig", "mode")
        evidence = {**cluster_evidence(cluster), "security_posture_mode": mode}
        if not exists:
            yield self.missing(cluster, "securityPostureConfig.mode")
        elif mode in {"BASIC", "ENTERPRISE"}:
            yield self.passed(
                cluster.resource, "GKE security posture scanning is enabled", evidence
            )
        else:
            yield self.failed(
                cluster.resource, "GKE security posture scanning is disabled", evidence
            )
