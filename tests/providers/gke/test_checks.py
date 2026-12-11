"""Tests for the GCP API-only GKE security baseline."""

from __future__ import annotations

from typing import Any

import pytest

import heimdall.engines.prowler.checks
import heimdall.providers.gke.checks  # noqa: F401 - registers checks
from heimdall.core import Status, default_registry
from heimdall.providers.gcp.errors import ApiDisabledError, PermissionDeniedError
from heimdall.providers.gke.checks.base import NodePoolCheck
from tests.providers.gke.fake import (
    gke_api,
    run_gke_check,
    secure_cluster,
    secure_node_pool,
    set_nested,
)

GKE_CHECKS = default_registry.select(providers=["gke"], engines=["native"])


def test_replaced_checks_are_not_registered() -> None:
    """REQ-0019-02/03/06: leave remaining GKE checks and external scans available."""
    ids = {check.metadata.id for check in default_registry.select()}
    assert "gke.identity.no_default_node_service_account" not in ids
    assert "gke.nodes.insecure_kubelet_readonly_port_disabled" not in ids
    assert {
        "gke.identity.metadata_server_enabled",
        "prowler.gke.cluster_scan",
        "prowler.gke.in_cluster_scan",
    } <= ids


@pytest.mark.parametrize("check_cls", GKE_CHECKS, ids=lambda check: check.metadata.id)
def test_secure_baseline_passes(check_cls: Any) -> None:
    """REQ-0005-22, REQ-0005-24"""
    findings = run_gke_check(check_cls, gke_api())
    assert findings
    assert {finding.status for finding in findings} == {Status.PASS}
    assert all(finding.evidence["mode"] == "STANDARD" for finding in findings)
    assert all(finding.evidence["location"] == "europe-north1" for finding in findings)


@pytest.mark.parametrize("check_cls", GKE_CHECKS, ids=lambda check: check.metadata.id)
def test_insecure_baseline_fails(check_cls: Any) -> None:
    """REQ-0005-22, REQ-0005-32"""
    cluster = secure_cluster()
    pool = secure_node_pool()
    api = gke_api(cluster=cluster, node_pools=[pool])
    _make_insecure(check_cls.metadata.id, cluster, pool, api)

    findings = run_gke_check(check_cls, api)

    assert findings
    assert {finding.status for finding in findings} == {Status.FAIL}


@pytest.mark.parametrize("check_cls", GKE_CHECKS, ids=lambda check: check.metadata.id)
def test_project_discovery_permission_errors_are_isolated(check_cls: Any) -> None:
    """REQ-0005-20, REQ-0005-21"""
    api = gke_api().fail(
        "list_gke_clusters",
        "p1",
        error=PermissionDeniedError("HTTP 403: denied"),
    )
    findings = run_gke_check(check_cls, api)
    assert [(finding.resource, finding.status) for finding in findings] == [
        ("projects/p1", Status.ERROR)
    ]


@pytest.mark.parametrize("check_cls", GKE_CHECKS, ids=lambda check: check.metadata.id)
def test_disabled_container_api_skips_project(check_cls: Any) -> None:
    """REQ-0005-20"""
    api = gke_api().fail(
        "list_gke_clusters",
        "p1",
        error=ApiDisabledError("Container API disabled"),
    )
    findings = run_gke_check(check_cls, api)
    assert [(finding.resource, finding.status) for finding in findings] == [
        ("projects/p1", Status.SKIPPED)
    ]


@pytest.mark.parametrize(
    "check_cls",
    [check for check in GKE_CHECKS if issubclass(check, NodePoolCheck)],
    ids=lambda check: check.metadata.id,
)
def test_unexposed_autopilot_node_state_is_skipped(check_cls: Any) -> None:
    """REQ-0005-23"""
    api = gke_api(cluster=secure_cluster(autopilot=True), node_pools=[])
    findings = run_gke_check(check_cls, api)
    assert [(finding.resource, finding.status) for finding in findings] == [
        ("projects/p1/locations/europe-north1/clusters/cluster-1", Status.SKIPPED)
    ]
    assert findings[0].evidence["mode"] == "AUTOPILOT"


def test_node_pool_api_error_is_cluster_scoped() -> None:
    """REQ-0005-21"""
    check_cls = default_registry.get("gke.nodes.auto_repair_enabled")
    api = gke_api().fail(
        "list_gke_node_pools",
        "p1",
        "europe-north1",
        "cluster-1",
        error=PermissionDeniedError("HTTP 403: denied"),
    )
    findings = run_gke_check(check_cls, api)
    assert [(finding.resource, finding.status) for finding in findings] == [
        ("projects/p1/locations/europe-north1/clusters/cluster-1", Status.ERROR)
    ]


def test_missing_node_field_is_not_inferred_as_secure() -> None:
    """REQ-0005-22"""
    pool = secure_node_pool()
    del pool["config"]["workloadMetadataConfig"]
    check_cls = default_registry.get("gke.identity.metadata_server_enabled")
    findings = run_gke_check(check_cls, gke_api(node_pools=[pool]))
    assert findings[0].status is Status.SKIPPED
    assert findings[0].evidence["missing_field"] == "config.workloadMetadataConfig.mode"


def test_legacy_private_endpoint_shape_is_supported() -> None:
    """REQ-0005-22"""
    cluster = secure_cluster()
    del cluster["controlPlaneEndpointsConfig"]
    check_cls = default_registry.get("gke.network.private_endpoint_enabled")
    findings = run_gke_check(check_cls, gke_api(cluster=cluster))
    assert findings[0].status is Status.PASS


def test_ambiguous_short_subnetwork_name_is_error() -> None:
    """REQ-0005-22"""
    check_cls = default_registry.get("gke.network.flow_logs_and_intranode_visibility")
    api = gke_api().set(
        "list_subnetworks",
        "p1",
        value=[
            {
                "name": "subnet-a",
                "region": "regions/europe-north1",
                "logConfig": {"enable": True},
            },
            {
                "name": "subnet-a",
                "region": "regions/us-central1",
                "logConfig": {"enable": False},
            },
        ],
    )
    findings = run_gke_check(check_cls, api)
    assert findings[0].status is Status.ERROR
    assert "could not be uniquely resolved" in findings[0].message


def _make_insecure(check_id: str, cluster: dict[str, Any], pool: dict[str, Any], api: Any) -> None:
    cluster_paths: dict[str, tuple[tuple[str, ...], Any]] = {
        "gke.auth.client_certificates_disabled": (
            ("masterAuth", "clientCertificateConfig", "issueClientCertificate"),
            True,
        ),
        "gke.auth.legacy_abac_disabled": (("legacyAbac", "enabled"), True),
        "gke.cluster.release_channel_enabled": (
            ("releaseChannel", "channel"),
            "UNSPECIFIED",
        ),
        "gke.identity.workload_identity_enabled": (
            ("workloadIdentityConfig", "workloadPool"),
            "",
        ),
        "gke.network.authorized_networks_enabled": (
            ("masterAuthorizedNetworksConfig", "enabled"),
            False,
        ),
        "gke.network.network_policy_enabled": (("networkPolicy", "enabled"), False),
        "gke.network.private_endpoint_enabled": (
            ("privateClusterConfig", "enablePrivateEndpoint"),
            False,
        ),
        "gke.network.private_nodes_enabled": (
            ("privateClusterConfig", "enablePrivateNodes"),
            False,
        ),
        "gke.network.vpc_native": (("ipAllocationPolicy", "useIpAliases"), False),
        "gke.nodes.shielded_nodes_enabled": (("shieldedNodes", "enabled"), False),
        "gke.secrets.application_layer_encryption": (
            ("databaseEncryption", "state"),
            "DECRYPTED",
        ),
        "gke.security.posture_enabled": (("securityPostureConfig", "mode"), "DISABLED"),
        "gke.supply_chain.binary_authorization_enabled": (
            ("binaryAuthorization", "evaluationMode"),
            "DISABLED",
        ),
    }
    pool_paths: dict[str, tuple[tuple[str, ...], Any]] = {
        "gke.identity.metadata_server_enabled": (
            ("config", "workloadMetadataConfig", "mode"),
            "GCE_METADATA",
        ),
        "gke.nodes.auto_repair_enabled": (("management", "autoRepair"), False),
        "gke.nodes.auto_upgrade_enabled": (("management", "autoUpgrade"), False),
        "gke.nodes.cos_containerd": (("config", "imageType"), "UBUNTU_CONTAINERD"),
        "gke.nodes.integrity_monitoring_enabled": (
            ("config", "shieldedInstanceConfig", "enableIntegrityMonitoring"),
            False,
        ),
        "gke.nodes.secure_boot_enabled": (
            ("config", "shieldedInstanceConfig", "enableSecureBoot"),
            False,
        ),
    }
    if check_id in cluster_paths:
        path, value = cluster_paths[check_id]
        set_nested(cluster, path, value)
        if check_id == "gke.network.network_policy_enabled":
            set_nested(cluster, ("networkConfig", "datapathProvider"), "LEGACY_DATAPATH")
        if check_id == "gke.network.private_endpoint_enabled":
            set_nested(
                cluster,
                (
                    "controlPlaneEndpointsConfig",
                    "ipEndpointsConfig",
                    "enablePublicEndpoint",
                ),
                True,
            )
        if check_id == "gke.supply_chain.binary_authorization_enabled":
            set_nested(cluster, ("binaryAuthorization", "enabled"), False)
        return
    if check_id in pool_paths:
        path, value = pool_paths[check_id]
        set_nested(pool, path, value)
        return
    if check_id == "gke.network.flow_logs_and_intranode_visibility":
        set_nested(cluster, ("networkConfig", "enableIntraNodeVisibility"), False)
        return
    if check_id == "gke.observability.logging_monitoring_enabled":
        cluster["loggingConfig"] = {"componentConfig": {"enableComponents": []}}
        return
    if check_id == "gke.registry.vulnerability_scanning_enabled":
        api.set(
            "get_service",
            "p1",
            "containerscanning.googleapis.com",
            value={"state": "DISABLED"},
        )
        return
    raise AssertionError(f"No insecure fixture for {check_id}")
