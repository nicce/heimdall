"""PASS/FAIL tests for organisation, org policy and logging checks."""

from __future__ import annotations

import pytest

from heimdall.core import Status
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.org import (
    BOOLEAN_CONSTRAINTS,
    LIST_CONSTRAINTS,
    OrgPolicyBaseline,
    boolean_enforced,
    list_restricted,
)
from heimdall.providers.gcp.errors import NotFoundError
from tests.providers.gcp.fake import (
    FakeGcpApi,
    make_env,
    policy,
    run_check,
)

ORG = "organizations/9"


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


def test_policy_helper_shape() -> None:
    assert policy(("roles/x", ["a"]))["bindings"] == [{"role": "roles/x", "members": ["a"]}]
