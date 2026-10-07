"""PASS/FAIL tests for organisation, org policy and logging checks."""

from __future__ import annotations

import pytest

from secassess.core import Status
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.checks.logging import (
    AssetInventoryEnabled,
    AuditLogsAllServices,
    SinkAllLogs,
    SinkRetentionLocked,
)
from secassess.providers.gcp.checks.org import (
    BOOLEAN_CONSTRAINTS,
    LIST_CONSTRAINTS,
    EssentialContacts,
    OrgPolicyBaseline,
    boolean_enforced,
    list_restricted,
)
from secassess.providers.gcp.errors import NotFoundError
from tests.providers.gcp.fake import (
    FakeGcpApi,
    api_with_projects,
    make_env,
    policy,
    run_check,
    statuses,
)

ORG = "organizations/9"


def test_essential_contacts() -> None:
    """REQ-0003-30"""
    api = FakeGcpApi().set(
        "list_essential_contacts",
        ORG,
        value=[
            {"notificationCategorySubscriptions": ["SECURITY", "TECHNICAL"]},
            {"notificationCategorySubscriptions": ["LEGAL"]},
        ],
    )
    findings = run_check(EssentialContacts, make_env(api, projects=()))
    assert statuses(findings) == [Status.FAIL]
    assert findings[0].evidence["missing"] == ["SUSPENSION", "TECHNICAL_INCIDENTS"]

    api.set("list_essential_contacts", ORG, value=[{"notificationCategorySubscriptions": ["ALL"]}])
    assert statuses(run_check(EssentialContacts, make_env(api, projects=()))) == [Status.PASS]


@pytest.mark.parametrize(
    ("rules", "expected"),
    [
        ([{"enforce": True}], True),
        ([{"enforce": True, "condition": {"expression": "x"}}], False),
        ([{"enforce": True}, {"enforce": False, "condition": {"expression": "x"}}], False),
        ([{"enforce": False}], False),
        ([], False),
    ],
)
def test_boolean_constraint_evaluation(rules: list[Json], expected: bool) -> None:
    """REQ-0003-33"""
    assert boolean_enforced({"spec": {"rules": rules}}) is expected


@pytest.mark.parametrize(
    ("rules", "expected"),
    [
        ([{"denyAll": True}], True),
        ([{"values": {"allowedValues": ["C0abc"]}}], True),
        ([{"values": {"allowedValues": ["x"]}}, {"allowAll": True}], False),
        ([{"values": {"deniedValues": ["x"]}}], False),
        ([], False),
    ],
)
def test_list_constraint_evaluation(rules: list[Json], expected: bool) -> None:
    """REQ-0003-33"""
    assert list_restricted({"spec": {"rules": rules}}) is expected


def test_org_policy_baseline() -> None:
    """REQ-0003-30, REQ-0003-33"""
    assert set(BOOLEAN_CONSTRAINTS) == {
        "iam.disableServiceAccountKeyCreation",
        "iam.disableServiceAccountKeyUpload",
        "iam.automaticIamGrantsForDefaultServiceAccounts",
        "compute.skipDefaultNetworkCreation",
        "compute.requireOsLogin",
        "compute.requireShieldedVm",
        "compute.disableSerialPortAccess",
        "storage.uniformBucketLevelAccess",
        "storage.publicAccessPrevention",
        "sql.restrictPublicIp",
    }
    assert set(LIST_CONSTRAINTS) == {
        "iam.allowedPolicyMemberDomains",
        "compute.vmExternalIpAccess",
        "gcp.resourceLocations",
    }
    api = FakeGcpApi()
    for constraint in BOOLEAN_CONSTRAINTS:
        api.set(
            "get_effective_org_policy",
            ORG,
            constraint,
            value={"spec": {"rules": [{"enforce": True}]}},
        )
    api.set(
        "get_effective_org_policy",
        ORG,
        "iam.allowedPolicyMemberDomains",
        value={"spec": {"rules": [{"values": {"allowedValues": ["C0abc"]}}]}},
    )
    api.set("get_effective_org_policy", ORG, "compute.vmExternalIpAccess", value={})
    api.fail(
        "get_effective_org_policy", ORG, "gcp.resourceLocations", error=NotFoundError("HTTP 404")
    )
    findings = {
        f.resource.rsplit("/", 1)[1]: f.status
        for f in run_check(OrgPolicyBaseline, make_env(api, projects=()))
    }
    assert len(findings) == len(BOOLEAN_CONSTRAINTS) + len(LIST_CONSTRAINTS)
    assert findings["compute.requireOsLogin"] is Status.PASS
    assert findings["iam.allowedPolicyMemberDomains"] is Status.PASS
    assert findings["compute.vmExternalIpAccess"] is Status.FAIL
    assert findings["gcp.resourceLocations"] is Status.ERROR


def _audit(*log_types: str, exempted: list[str] | None = None) -> Json:
    configs = [
        {"logType": t, **({"exemptedMembers": exempted} if exempted else {})} for t in log_types
    ]
    return {"auditConfigs": [{"service": "allServices", "auditLogConfigs": configs}]}


def _folder_project_api() -> FakeGcpApi:
    api = api_with_projects("p1", parent="folders/5")
    api.set("get_folder", "folders/5", value={"name": "folders/5", "parent": ORG})
    return api


def test_audit_logs_inherited_from_ancestors() -> None:
    """REQ-0003-30"""
    api = _folder_project_api()
    api.set("get_iam_policy", "folders/5", value=_audit("DATA_READ"))
    api.set("get_iam_policy", ORG, value=_audit("DATA_WRITE", "ADMIN_READ"))
    api.set(
        "get_iam_policy",
        "projects/p1",
        value={
            "auditConfigs": [
                {"service": "storage.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]}
            ]
        },
    )
    assert statuses(run_check(AuditLogsAllServices, make_env(api))) == [Status.PASS]


def test_audit_logs_missing_or_exempted() -> None:
    """REQ-0003-30"""
    api = _folder_project_api().set("get_iam_policy", ORG, value=_audit("DATA_READ"))
    findings = run_check(AuditLogsAllServices, make_env(api))
    assert statuses(findings) == [Status.FAIL]
    assert "DATA_WRITE" in findings[0].message

    api.set(
        "get_iam_policy", ORG, value=_audit("DATA_READ", "DATA_WRITE", exempted=["user:a@x.com"])
    )
    findings = run_check(AuditLogsAllServices, make_env(api))
    assert statuses(findings) == [Status.FAIL]
    assert "exempted" in findings[0].message


def test_sink_all_logs() -> None:
    """REQ-0003-30"""
    api = _folder_project_api()
    api.set("list_sinks", "projects/p1", value=[{"name": "_Default", "filter": "NOT LOG_ID(x)"}])
    api.set("list_sinks", "folders/5", value=[{"name": "nochildren", "filter": ""}])
    api.set(
        "list_sinks", ORG, value=[{"name": "disabled", "includeChildren": True, "disabled": True}]
    )
    assert statuses(run_check(SinkAllLogs, make_env(api))) == [Status.FAIL]

    api.set("list_sinks", ORG, value=[{"name": "all", "includeChildren": True}])
    findings = run_check(SinkAllLogs, make_env(api))
    assert statuses(findings) == [Status.PASS]
    assert findings[0].evidence["sink"] == f"{ORG}/sinks/all"

    api.set("list_sinks", "projects/p1", value=[{"name": "local", "destination": "x"}])
    assert statuses(run_check(SinkAllLogs, make_env(api))) == [Status.PASS]


def test_sink_retention_locked() -> None:
    """REQ-0003-30"""
    api = api_with_projects("p1")
    api.set(
        "list_sinks",
        ORG,
        value=[
            {"name": "_Required", "destination": "storage.googleapis.com/ignored"},
            {"name": "locked-gcs", "destination": "storage.googleapis.com/locked"},
            {"name": "bq", "destination": "bigquery.googleapis.com/projects/p1/datasets/d"},
        ],
    )
    api.set(
        "list_sinks",
        "projects/p1",
        value=[
            {"name": "open-gcs", "destination": "storage.googleapis.com/open"},
            {
                "name": "logbucket",
                "destination": "logging.googleapis.com/projects/p1/locations/global/buckets/b",
            },
            {"name": "denied", "destination": "storage.googleapis.com/other"},
        ],
    )
    api.set("get_storage_bucket", "locked", value={"retentionPolicy": {"isLocked": True}})
    api.set("get_storage_bucket", "open", value={"retentionPolicy": {"retentionPeriod": "1"}})
    api.set("get_log_bucket", "projects/p1/locations/global/buckets/b", value={"locked": True})
    api.fail("get_storage_bucket", "other", error=NotFoundError("HTTP 404"))
    api.fail("get_storage_bucket", "ignored", error=AssertionError("_ sinks must be skipped"))

    findings = {f.resource: f.status for f in run_check(SinkRetentionLocked, make_env(api))}
    assert findings == {
        f"{ORG}/sinks/locked-gcs": Status.PASS,
        "projects/p1/sinks/open-gcs": Status.FAIL,
        "projects/p1/sinks/logbucket": Status.PASS,
        "projects/p1/sinks/denied": Status.ERROR,
    }


def test_asset_inventory_enabled() -> None:
    """REQ-0003-30"""
    api = api_with_projects("p1", "p2")
    api.set("get_service", "p1", "cloudasset.googleapis.com", value={"state": "ENABLED"})
    api.set("get_service", "p2", "cloudasset.googleapis.com", value={"state": "DISABLED"})
    findings = run_check(AssetInventoryEnabled, make_env(api, projects=["p1", "p2"]))
    assert [(f.resource, f.status) for f in findings] == [
        ("projects/p1", Status.PASS),
        ("projects/p2", Status.FAIL),
    ]


def test_policy_helper_shape() -> None:
    assert policy(("roles/x", ["a"]))["bindings"] == [{"role": "roles/x", "members": ["a"]}]
