"""Tests for required audit logging checks."""

from __future__ import annotations

from heimdall.core import Status
from heimdall.providers.gcp.checks.logging import RequiredAuditLogs
from heimdall.providers.gcp.errors import PermissionDeniedError
from tests.providers.gcp.fake import api_with_projects, make_env, run_check


def _audit_policy(*log_types: str, exempted_members: list[str] | None = None) -> dict[str, object]:
    return {
        "auditConfigs": [
            {
                "service": "allServices",
                "auditLogConfigs": [
                    {
                        "logType": log_type,
                        **({"exemptedMembers": exempted_members} if exempted_members else {}),
                    }
                    for log_type in log_types
                ],
            }
        ]
    }


def test_required_audit_logs_can_be_configured_on_the_project() -> None:
    """REQ-0022-07"""
    api = api_with_projects("p1").set(
        "get_iam_policy",
        "projects/p1",
        value=_audit_policy("DATA_READ", "DATA_WRITE"),
    )

    findings = run_check(RequiredAuditLogs, make_env(api))

    assert [finding.status for finding in findings] == [Status.PASS]
    assert findings[0].evidence["policy_resources"] == ["projects/p1", "organizations/9"]


def test_required_audit_logs_can_be_inherited_from_an_ancestor() -> None:
    """REQ-0022-07"""
    api = (
        api_with_projects("p1")
        .set(
            "get_iam_policy",
            "projects/p1",
            value=_audit_policy("DATA_WRITE"),
        )
        .set(
            "get_iam_policy",
            "organizations/9",
            value=_audit_policy("DATA_READ"),
        )
    )

    assert [finding.status for finding in run_check(RequiredAuditLogs, make_env(api))] == [
        Status.PASS
    ]


def test_required_audit_logs_read_folder_ancestors() -> None:
    """REQ-0022-07"""
    api = (
        api_with_projects("p1", parent="folders/42")
        .set(
            "get_folder",
            "folders/42",
            value={"name": "folders/42", "parent": "organizations/9"},
        )
        .set("get_iam_policy", "projects/p1", value={})
        .set(
            "get_iam_policy",
            "folders/42",
            value=_audit_policy("DATA_READ", "DATA_WRITE"),
        )
        .set("get_iam_policy", "organizations/9", value={})
    )

    findings = run_check(RequiredAuditLogs, make_env(api))

    assert findings[0].status is Status.PASS
    assert findings[0].evidence["policy_resources"] == [
        "projects/p1",
        "folders/42",
        "organizations/9",
    ]


def test_required_audit_logs_fail_when_log_types_are_missing_or_exempted() -> None:
    """REQ-0022-07"""
    missing_type = api_with_projects("p1").set(
        "get_iam_policy",
        "organizations/9",
        value=_audit_policy("DATA_READ"),
    )
    exemption = api_with_projects("p1").set(
        "get_iam_policy",
        "organizations/9",
        value=_audit_policy(
            "DATA_READ", "DATA_WRITE", exempted_members=["user:synthetic@example.test"]
        ),
    )

    assert [finding.status for finding in run_check(RequiredAuditLogs, make_env(missing_type))] == [
        Status.FAIL
    ]
    exemption_findings = run_check(RequiredAuditLogs, make_env(exemption))
    assert [finding.status for finding in exemption_findings] == [Status.FAIL]
    assert exemption_findings[0].evidence["exempted_member_count"] == 1


def test_service_specific_data_access_exemption_is_not_hidden_by_all_services_config() -> None:
    """REQ-0022-07"""
    api = (
        api_with_projects("p1")
        .set(
            "get_iam_policy",
            "projects/p1",
            value={
                "auditConfigs": [
                    {
                        "service": "storage.googleapis.com",
                        "auditLogConfigs": [
                            {
                                "logType": "DATA_READ",
                                "exemptedMembers": ["user:synthetic@example.test"],
                            }
                        ],
                    }
                ]
            },
        )
        .set(
            "get_iam_policy",
            "organizations/9",
            value=_audit_policy("DATA_READ", "DATA_WRITE"),
        )
    )

    findings = run_check(RequiredAuditLogs, make_env(api))

    assert findings[0].status is Status.FAIL
    assert findings[0].evidence["exempted_member_count"] == 1


def test_malformed_audit_log_type_warns() -> None:
    """REQ-0022-07"""
    api = api_with_projects("p1").set(
        "get_iam_policy",
        "projects/p1",
        value={
            "auditConfigs": [
                {
                    "service": "allServices",
                    "auditLogConfigs": [{"logType": ["DATA_READ"]}],
                }
            ]
        },
    )

    findings = run_check(RequiredAuditLogs, make_env(api))

    assert [finding.status for finding in findings] == [Status.WARN]


def test_audit_policy_read_error_is_scoped_to_the_project() -> None:
    """REQ-0022-07"""
    api = api_with_projects("p1").fail(
        "get_iam_policy",
        "organizations/9",
        error=PermissionDeniedError("HTTP 403: denied"),
    )

    findings = run_check(RequiredAuditLogs, make_env(api))

    assert [(finding.resource, finding.status) for finding in findings] == [
        ("projects/p1", Status.ERROR)
    ]
