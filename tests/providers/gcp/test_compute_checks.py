"""Tests for Compute Engine instance checks (CIS GCP §4)."""

from __future__ import annotations

from typing import Any

import pytest

from secassess.core import Check, Status
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.checks.compute import (
    BlockProjectSshKeys,
    ConfidentialComputing,
    NoDefaultServiceAccount,
    NoDefaultServiceAccountFullAccess,
    NoIpForwarding,
    NoPublicIp,
    OsLoginEnabled,
    SerialPortDisabled,
    ShieldedVm,
)
from tests.providers.gcp.fake import FakeGcpApi, api_with_projects, make_env, run_check

ZONE = "https://www.googleapis.com/compute/v1/projects/p1/zones/europe-north1-a"
DEFAULT_SA = "1-compute@developer.gserviceaccount.com"
FULL = "https://www.googleapis.com/auth/cloud-platform"
INSTANCE_CHECKS: list[type[Check]] = [
    NoDefaultServiceAccount,
    NoDefaultServiceAccountFullAccess,
    BlockProjectSshKeys,
    SerialPortDisabled,
    NoIpForwarding,
    ShieldedVm,
    NoPublicIp,
    ConfidentialComputing,
]


def _metadata(**items: str) -> Json:
    return {"items": [{"key": k.replace("_", "-"), "value": v} for k, v in items.items()]}


def _vm(name: str = "vm", **extra: Any) -> Json:
    return {"name": name, "zone": ZONE, "machineType": f"{ZONE}/machineTypes/e2-small", **extra}


def _api(*instances: Json, project_metadata: Json | None = None) -> FakeGcpApi:
    api = api_with_projects("p1").set("list_instances", "p1", value=list(instances))
    if project_metadata is not None:
        api.set("get_compute_project", "p1", value={"commonInstanceMetadata": project_metadata})
    return api


def _results(check: type[Check], api: FakeGcpApi) -> dict[str, Status]:
    return {f.resource.rsplit("/", 1)[-1]: f.status for f in run_check(check, make_env(api))}


@pytest.mark.parametrize("check", INSTANCE_CHECKS, ids=lambda c: c.metadata.id)
def test_gke_nodes_are_excluded(check: type[Check]) -> None:
    """REQ-0004-03"""
    node = _vm("gke-node", labels={"goog-gke-node": ""}, canIpForward=True)
    findings = run_check(check, make_env(_api(node)))
    assert [(f.resource, f.status) for f in findings] == [("projects/p1", Status.PASS)]


def test_instance_resource_name() -> None:
    """REQ-0004-24"""
    findings = run_check(NoIpForwarding, make_env(_api(_vm("web"))))
    assert [f.resource for f in findings] == ["projects/p1/zones/europe-north1-a/instances/web"]


def test_default_service_account() -> None:
    """REQ-0004-24"""
    api = _api(
        _vm("default", serviceAccounts=[{"email": DEFAULT_SA, "scopes": ["x"]}]),
        _vm("default-full", serviceAccounts=[{"email": DEFAULT_SA, "scopes": [FULL]}]),
        _vm(
            "custom-full",
            serviceAccounts=[{"email": "app@p1.iam.gserviceaccount.com", "scopes": [FULL]}],
        ),
        _vm("none"),
    )
    assert _results(NoDefaultServiceAccount, api) == {
        "default": Status.FAIL,
        "default-full": Status.FAIL,
        "custom-full": Status.PASS,
        "none": Status.PASS,
    }
    assert _results(NoDefaultServiceAccountFullAccess, api) == {
        "default": Status.PASS,
        "default-full": Status.FAIL,
        "custom-full": Status.PASS,
        "none": Status.PASS,
    }


def test_block_project_ssh_keys() -> None:
    """REQ-0004-24"""
    api = _api(
        _vm("blocked", metadata=_metadata(block_project_ssh_keys="TRUE")),
        _vm("open", metadata=_metadata(block_project_ssh_keys="false")),
        _vm("unset"),
    )
    assert _results(BlockProjectSshKeys, api) == {
        "blocked": Status.PASS,
        "open": Status.FAIL,
        "unset": Status.FAIL,
    }


def test_os_login() -> None:
    """REQ-0004-03, REQ-0004-24"""
    api = _api(
        _vm("override", metadata=_metadata(enable_oslogin="FALSE")),
        _vm("gke", labels={"goog-gke-node": ""}, metadata=_metadata(enable_oslogin="false")),
        _vm("inherit"),
        project_metadata=_metadata(enable_oslogin="True"),
    )
    assert _results(OsLoginEnabled, api) == {"p1": Status.PASS, "override": Status.FAIL}
    assert _results(OsLoginEnabled, _api(_vm("inherit"), project_metadata={})) == {
        "p1": Status.FAIL
    }


def test_serial_port_uses_instance_then_project_metadata() -> None:
    """REQ-0004-24"""
    api = _api(
        _vm("on", metadata=_metadata(serial_port_enable="1")),
        _vm("off", metadata=_metadata(serial_port_enable="false")),
        _vm("inherit"),
        project_metadata=_metadata(serial_port_enable="true"),
    )
    assert _results(SerialPortDisabled, api) == {
        "on": Status.FAIL,
        "off": Status.PASS,
        "inherit": Status.FAIL,
    }
    assert _results(SerialPortDisabled, _api(_vm("inherit"), project_metadata={})) == {
        "inherit": Status.PASS
    }


def test_ip_forwarding() -> None:
    """REQ-0004-24"""
    api = _api(_vm("router", canIpForward=True), _vm("app", canIpForward=False))
    assert _results(NoIpForwarding, api) == {"router": Status.FAIL, "app": Status.PASS}


def test_shielded_vm() -> None:
    """REQ-0004-24"""
    api = _api(
        _vm("ok", shieldedInstanceConfig={"enableVtpm": True, "enableIntegrityMonitoring": True}),
        _vm("partial", shieldedInstanceConfig={"enableVtpm": True}),
        _vm("none"),
    )
    assert _results(ShieldedVm, api) == {
        "ok": Status.PASS,
        "partial": Status.FAIL,
        "none": Status.FAIL,
    }


def test_public_ip() -> None:
    """REQ-0004-24"""
    api = _api(
        _vm("public", networkInterfaces=[{"accessConfigs": [{"natIP": "203.0.113.5"}]}]),
        _vm("private", networkInterfaces=[{"networkIP": "10.0.0.2"}]),
    )
    findings = {f.resource.rsplit("/", 1)[-1]: f for f in run_check(NoPublicIp, make_env(api))}
    assert findings["public"].status is Status.FAIL
    assert findings["public"].evidence["external_ips"] == ["203.0.113.5"]
    assert findings["private"].status is Status.PASS


def test_confidential_computing_only_evaluates_n2d() -> None:
    """REQ-0004-24"""
    n2d = f"{ZONE}/machineTypes/n2d-standard-2"
    api = _api(
        _vm("cvm", machineType=n2d, confidentialInstanceConfig={"enableConfidentialCompute": True}),
        _vm("plain", machineType=n2d),
        _vm("e2"),
    )
    assert _results(ConfidentialComputing, api) == {"cvm": Status.PASS, "plain": Status.FAIL}
    assert _results(ConfidentialComputing, _api(_vm("e2"))) == {"p1": Status.PASS}
