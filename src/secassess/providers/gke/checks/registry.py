"""GKE registry checks."""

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

_SCANNING_SERVICE = "containerscanning.googleapis.com"


@register
class VulnerabilityScanningEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.registry.vulnerability_scanning_enabled",
        title="Container image vulnerability scanning is enabled",
        description="The project must enable the Container Scanning API.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.1.1"),
        remediation="Enable containerscanning.googleapis.com in the cluster project.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        service = env.api.get_service(cluster.project_id, _SCANNING_SERVICE)
        state = service.get("state")
        evidence = {
            **cluster_evidence(cluster),
            "service": _SCANNING_SERVICE,
            "state": state,
        }
        if state == "ENABLED":
            yield self.passed(
                cluster.resource, "Container image vulnerability scanning is enabled", evidence
            )
        else:
            yield self.failed(
                cluster.resource, "Container image vulnerability scanning is not enabled", evidence
            )
