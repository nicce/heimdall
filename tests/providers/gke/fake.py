"""GKE fixtures over the shared in-memory GCP API."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from secassess.core import Check, Finding, Runner, ScanContext
from secassess.providers.gcp.api import Json
from secassess.providers.gke.environment import GkeEnvironment
from tests.conftest import FIXED_TIME
from tests.providers.gcp.fake import FakeGcpApi


def secure_cluster(
    *,
    project_id: str = "p1",
    name: str = "cluster-1",
    location: str = "europe-north1",
    autopilot: bool = False,
) -> Json:
    return {
        "name": name,
        "location": location,
        "autopilot": {"enabled": autopilot},
        "masterAuth": {"clientCertificateConfig": {"issueClientCertificate": False}},
        "legacyAbac": {"enabled": False},
        "networkPolicy": {"enabled": True},
        "networkConfig": {
            "datapathProvider": "ADVANCED_DATAPATH",
            "enableIntraNodeVisibility": True,
        },
        "subnetwork": "subnet-a",
        "workloadIdentityConfig": {"workloadPool": f"{project_id}.svc.id.goog"},
        "databaseEncryption": {
            "state": "ENCRYPTED",
            "keyName": f"projects/{project_id}/locations/global/keyRings/r/cryptoKeys/k",
        },
        "releaseChannel": {"channel": "REGULAR"},
        "shieldedNodes": {"enabled": True},
        "ipAllocationPolicy": {"useIpAliases": True},
        "masterAuthorizedNetworksConfig": {"enabled": True},
        "privateClusterConfig": {
            "enablePrivateEndpoint": True,
            "enablePrivateNodes": True,
        },
        "controlPlaneEndpointsConfig": {"ipEndpointsConfig": {"enablePublicEndpoint": False}},
        "loggingConfig": {
            "componentConfig": {"enableComponents": ["SYSTEM_COMPONENTS", "WORKLOADS"]}
        },
        "monitoringConfig": {"componentConfig": {"enableComponents": ["SYSTEM_COMPONENTS"]}},
        "binaryAuthorization": {"evaluationMode": "PROJECT_SINGLETON_POLICY_ENFORCE"},
        "securityPostureConfig": {"mode": "BASIC"},
    }


def secure_node_pool(name: str = "pool-1") -> Json:
    return {
        "name": name,
        "config": {
            "serviceAccount": "gke-nodes@p1.iam.gserviceaccount.com",
            "workloadMetadataConfig": {"mode": "GKE_METADATA"},
            "imageType": "COS_CONTAINERD",
            "insecureKubeletReadonlyPortEnabled": False,
            "shieldedInstanceConfig": {
                "enableIntegrityMonitoring": True,
                "enableSecureBoot": True,
            },
        },
        "management": {"autoRepair": True, "autoUpgrade": True},
    }


def gke_api(
    *,
    cluster: Json | None = None,
    node_pools: list[Json] | None = None,
    project_id: str = "p1",
) -> FakeGcpApi:
    cluster = cluster or secure_cluster(project_id=project_id)
    location = str(cluster["location"])
    name = str(cluster["name"])
    return (
        FakeGcpApi()
        .set("list_gke_clusters", project_id, value=[cluster])
        .set(
            "list_gke_node_pools",
            project_id,
            location,
            name,
            value=node_pools if node_pools is not None else [secure_node_pool()],
        )
        .set(
            "get_service",
            project_id,
            "containerscanning.googleapis.com",
            value={"state": "ENABLED"},
        )
        .set(
            "list_subnetworks",
            project_id,
            value=[{"name": "subnet-a", "logConfig": {"enable": True}}],
        )
    )


def make_gke_env(
    api: FakeGcpApi, *, projects: Iterable[str] = ("p1",), clusters: Iterable[str] = ()
) -> GkeEnvironment:
    return GkeEnvironment(api, projects=list(projects), clusters=list(clusters))


def run_gke_check(
    check_cls: type[Check], api: FakeGcpApi, *, projects: Iterable[str] = ("p1",)
) -> list[Finding]:
    env = make_gke_env(api, projects=projects)
    result = Runner(clock=lambda: FIXED_TIME).run([check_cls], ScanContext(clients={"gke": env}))
    return list(result.findings)


def set_nested(data: Json, path: tuple[str, ...], value: Any) -> None:
    target = data
    for key in path[:-1]:
        child = target.setdefault(key, {})
        if not isinstance(child, dict):
            raise TypeError(f"{'.'.join(path[:-1])} is not a mapping")
        target = child
    target[path[-1]] = value
