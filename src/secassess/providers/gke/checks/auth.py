"""GKE authentication checks."""

from __future__ import annotations

from collections.abc import Iterable

from secassess.core import CheckMetadata, Finding, Severity, register
from secassess.providers.gke.checks.base import (
    PROVIDER,
    SCOPE,
    ClusterCheck,
    cis,
    cluster_evidence,
    hardening,
)
from secassess.providers.gke.environment import GkeCluster, GkeEnvironment


@register
class ClientCertificatesDisabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.auth.client_certificates_disabled",
        title="Legacy client certificate issuance is disabled",
        description="GKE must not issue static client certificates for user authentication.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("2.1.1"),
        remediation="Disable client certificate issuance and use IAM-based authentication.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        enabled = (
            cluster.data.get("masterAuth", {})
            .get("clientCertificateConfig", {})
            .get("issueClientCertificate", False)
        )
        evidence = {**cluster_evidence(cluster), "issue_client_certificate": enabled}
        if enabled is True:
            yield self.failed(
                cluster.resource, "Legacy client certificate issuance is enabled", evidence
            )
        else:
            yield self.passed(
                cluster.resource, "Legacy client certificate issuance is disabled", evidence
            )


@register
class LegacyAbacDisabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.auth.legacy_abac_disabled",
        title="Legacy ABAC is disabled",
        description="GKE clusters must use RBAC instead of legacy attribute-based access control.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=hardening("Legacy ABAC"),
        remediation="Disable legacy ABAC on the cluster.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        enabled = cluster.data.get("legacyAbac", {}).get("enabled", False)
        evidence = {**cluster_evidence(cluster), "legacy_abac_enabled": enabled}
        if enabled is True:
            yield self.failed(cluster.resource, "Legacy ABAC is enabled", evidence)
        else:
            yield self.passed(cluster.resource, "Legacy ABAC is disabled", evidence)
