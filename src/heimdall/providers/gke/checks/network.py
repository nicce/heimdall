"""GKE network checks."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from heimdall.core import CheckMetadata, Finding, Severity, register
from heimdall.providers.gcp.api import Json
from heimdall.providers.gke.checks.base import (
    PROVIDER,
    SCOPE,
    ClusterCheck,
    cis,
    cluster_evidence,
)
from heimdall.providers.gke.environment import GkeCluster, GkeEnvironment, nested


@register
class NetworkPolicyEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.network.network_policy_enabled",
        title="Network Policy enforcement is enabled",
        description="The cluster CNI must support Kubernetes Network Policy enforcement.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("4.3.1"),
        remediation="Enable GKE Network Policy or Dataplane V2.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        network_policy = cluster.data.get("networkPolicy", {}).get("enabled") is True
        datapath = cluster.data.get("networkConfig", {}).get("datapathProvider")
        enabled = network_policy or datapath == "ADVANCED_DATAPATH"
        evidence = {
            **cluster_evidence(cluster),
            "network_policy_enabled": network_policy,
            "datapath_provider": datapath,
        }
        if enabled:
            yield self.passed(cluster.resource, "Network Policy enforcement is enabled", evidence)
        else:
            yield self.failed(
                cluster.resource, "Network Policy enforcement is not enabled", evidence
            )


@register
class FlowLogsAndIntranodeVisibility(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.network.flow_logs_and_intranode_visibility",
        title="VPC Flow Logs and intranode visibility are enabled",
        description=(
            "Cluster traffic must be visible through intranode visibility and VPC Flow Logs."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.6.1"),
        remediation="Enable intranode visibility and VPC Flow Logs on the cluster subnetwork.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        intranode = _intranode_visibility(cluster.data)
        subnetwork = str(
            cluster.data.get("subnetwork")
            or cluster.data.get("networkConfig", {}).get("subnetwork")
            or ""
        )
        if not subnetwork:
            yield self.missing(cluster, "subnetwork")
            return
        subnet = _find_subnetwork(env.api.list_subnetworks(cluster.project_id), subnetwork)
        if subnet is None:
            yield self.error(
                cluster.resource,
                f"Cluster subnetwork {subnetwork!r} could not be uniquely resolved",
                {**cluster_evidence(cluster), "subnetwork": subnetwork},
            )
            return
        flow_logs = _flow_logs_enabled(subnet)
        evidence = {
            **cluster_evidence(cluster),
            "subnetwork": subnetwork,
            "intranode_visibility": intranode,
            "flow_logs": flow_logs,
        }
        if intranode and flow_logs:
            yield self.passed(
                cluster.resource, "VPC Flow Logs and intranode visibility are enabled", evidence
            )
        else:
            yield self.failed(
                cluster.resource,
                "VPC Flow Logs and intranode visibility are not both enabled",
                evidence,
            )


@register
class VpcNative(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.network.vpc_native",
        title="VPC-native networking is enabled",
        description="The cluster must use alias IPs and VPC-native networking.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.6.2"),
        remediation="Migrate the cluster to VPC-native networking.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        enabled = cluster.data.get("ipAllocationPolicy", {}).get("useIpAliases")
        evidence = {**cluster_evidence(cluster), "use_ip_aliases": enabled}
        if enabled is True:
            yield self.passed(cluster.resource, "VPC-native networking is enabled", evidence)
        else:
            yield self.failed(cluster.resource, "VPC-native networking is not enabled", evidence)


@register
class PrivateNodesConfigured(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.network.private_nodes_configured",
        title="GKE nodes use private IP addresses",
        description="GKE clusters must enable private nodes.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.6.5"),
        remediation="Enable private nodes in the cluster's private cluster configuration.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        exists, enabled = nested(cluster.data, "privateClusterConfig", "enablePrivateNodes")
        evidence = {**cluster_evidence(cluster), "private_nodes_enabled": enabled}
        if not exists:
            yield self.missing(cluster, "privateClusterConfig.enablePrivateNodes")
        elif enabled is True:
            yield self.passed(cluster.resource, "GKE nodes use private IP addresses", evidence)
        else:
            yield self.failed(
                cluster.resource, "GKE nodes do not use private IP addresses", evidence
            )


@register
class AuthorizedNetworksEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.network.authorized_networks_enabled",
        title="Control-plane authorized networks are enabled",
        description="IP access to the GKE control plane must be restricted to authorized networks.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.6.3"),
        remediation="Enable control-plane authorized networks with approved source ranges.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        enabled = cluster.data.get("masterAuthorizedNetworksConfig", {}).get("enabled")
        evidence = {**cluster_evidence(cluster), "authorized_networks_enabled": enabled}
        if enabled is True:
            yield self.passed(
                cluster.resource, "Control-plane authorized networks are enabled", evidence
            )
        else:
            yield self.failed(
                cluster.resource, "Control-plane authorized networks are not enabled", evidence
            )


@register
class PrivateEndpointEnabled(ClusterCheck):
    metadata = CheckMetadata(
        id="gke.network.private_endpoint_enabled",
        title="Private control-plane endpoint is enabled",
        description="The control plane must use a private endpoint without public IP access.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.6.4"),
        remediation="Enable the private endpoint and disable the public IP endpoint.",
    )

    def evaluate_cluster(self, env: GkeEnvironment, cluster: GkeCluster) -> Iterable[Finding]:
        private = cluster.data.get("privateClusterConfig", {}).get("enablePrivateEndpoint")
        public_exists, public = nested(
            cluster.data,
            "controlPlaneEndpointsConfig",
            "ipEndpointsConfig",
            "enablePublicEndpoint",
        )
        evidence = {
            **cluster_evidence(cluster),
            "private_endpoint_enabled": private,
            "public_endpoint_enabled": public if public_exists else None,
        }
        public_disabled = public is False if public_exists else private is True
        if private is True and public_disabled:
            yield self.passed(
                cluster.resource,
                "Private control-plane endpoint is enabled and public IP access is disabled",
                evidence,
            )
        else:
            yield self.failed(
                cluster.resource,
                "Control plane is not private-only",
                evidence,
            )


def _intranode_visibility(cluster: Json) -> bool:
    network_config = cluster.get("networkConfig", {})
    if "enableIntraNodeVisibility" in network_config:
        return network_config["enableIntraNodeVisibility"] is True
    return cluster.get("enableIntraNodeVisibility") is True


def _find_subnetwork(subnetworks: list[Json], target: str) -> Json | None:
    normalized_target = _normalize_subnetwork(target)
    if "/" in normalized_target:
        for subnet in subnetworks:
            for value in (subnet.get("selfLink"), subnet.get("name")):
                candidate = _normalize_subnetwork(str(value or ""))
                if candidate == normalized_target or candidate.endswith(f"/{normalized_target}"):
                    return subnet
        return None

    matches: list[Json] = []
    for subnet in subnetworks:
        candidates: tuple[Any, ...] = (subnet.get("name"), subnet.get("selfLink"))
        if any(
            _normalize_subnetwork(str(value or "")).split("/")[-1] == target for value in candidates
        ):
            matches.append(subnet)
    return matches[0] if len(matches) == 1 else None


def _normalize_subnetwork(value: str) -> str:
    return value.removeprefix("https://www.googleapis.com/compute/v1/").strip("/")


def _flow_logs_enabled(subnet: Json) -> bool:
    if subnet.get("enableFlowLogs") is True:
        return True
    return subnet.get("logConfig", {}).get("enable") is True
