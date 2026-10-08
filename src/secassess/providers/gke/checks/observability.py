"""GKE observability checks."""

from __future__ import annotations

from collections.abc import Iterable

from secassess.core import CheckMetadata, Finding, Severity, register
from secassess.providers.gcp.api import Json
from secassess.providers.gke.checks.base import (
    PROVIDER,
    SCOPE,
    ClusterCheck,
    cis,
    cluster_evidence,
)
from secassess.providers.gke.environment import GkeCluster, GkeEnvironment

_SYSTEM_COMPONENTS = "SYSTEM_COMPONENTS"


@register
class LoggingMonitoringEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.observability.logging_monitoring_enabled",
        title="Cloud Logging and Monitoring are enabled",
        description="GKE system components must export logs and metrics to Google Cloud.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.7.1"),
        remediation="Enable Cloud Logging and Cloud Monitoring for GKE system components.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        logging_enabled, logging_value = _service_enabled(
            cluster.data, "loggingConfig", "loggingService"
        )
        monitoring_enabled, monitoring_value = _service_enabled(
            cluster.data, "monitoringConfig", "monitoringService"
        )
        evidence = {
            **cluster_evidence(cluster),
            "logging": logging_value,
            "monitoring": monitoring_value,
        }
        if logging_enabled is None or monitoring_enabled is None:
            missing = (
                "logging configuration" if logging_enabled is None else "monitoring configuration"
            )
            yield self.missing(cluster, missing, evidence=evidence)
        elif logging_enabled and monitoring_enabled:
            yield self.passed(
                cluster.resource, "Cloud Logging and Monitoring are enabled", evidence
            )
        else:
            yield self.failed(
                cluster.resource, "Cloud Logging and Monitoring are not both enabled", evidence
            )


def _service_enabled(
    cluster: Json, config_name: str, legacy_name: str
) -> tuple[bool | None, object]:
    config = cluster.get(config_name)
    if isinstance(config, dict):
        components = config.get("componentConfig", {}).get("enableComponents")
        if isinstance(components, list):
            return _SYSTEM_COMPONENTS in components, list(components)
    if legacy_name in cluster:
        value = cluster[legacy_name]
        return value not in {"", "none", None}, value
    return None, None
