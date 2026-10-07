"""Tests for log metric alert checks (REQ-0004-20)."""

from __future__ import annotations

from typing import Any

import pytest

from secassess.core import Check, Status
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.checks.monitoring import (
    AlertAuditConfigChanges,
    AlertBucketIamChanges,
    AlertCustomRoleChanges,
    AlertFirewallChanges,
    AlertNetworkChanges,
    AlertProjectOwnershipChanges,
    AlertRouteChanges,
    AlertSqlConfigChanges,
    LogMetricAlertCheck,
    alert_references_metric,
    metric_matches,
)
from secassess.providers.gcp.errors import PermissionDeniedError
from tests.providers.gcp.fake import FakeGcpApi, api_with_projects, make_env, run_check

# Filters as published in the CIS GCP v5.0.0 remediation procedures.
CIS_FILTERS: dict[type[LogMetricAlertCheck], str] = {
    AlertProjectOwnershipChanges: (
        '(protoPayload.serviceName="cloudresourcemanager.googleapis.com") '
        "AND (ProjectOwnership OR projectOwnerInvitee) "
        'OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE" '
        'AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner") '
        'OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" '
        'AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")'
    ),
    AlertAuditConfigChanges: (
        'protoPayload.methodName="SetIamPolicy" AND '
        "protoPayload.serviceData.policyDelta.auditConfigDeltas:*"
    ),
    AlertCustomRoleChanges: (
        'resource.type="iam_role" AND (protoPayload.methodName="google.iam.admin.v1.CreateRole" '
        'OR protoPayload.methodName="google.iam.admin.v1.DeleteRole" '
        'OR protoPayload.methodName="google.iam.admin.v1.UpdateRole" '
        'OR protoPayload.methodName="google.iam.admin.v1.UndeleteRole")'
    ),
    AlertFirewallChanges: (
        'resource.type="gce_firewall_rule" '
        'AND (protoPayload.methodName:"compute.firewalls.patch" '
        'OR protoPayload.methodName:"compute.firewalls.insert" '
        'OR protoPayload.methodName:"compute.firewalls.delete")'
    ),
    AlertRouteChanges: (
        'resource.type="gce_route" AND (protoPayload.methodName:"compute.routes.delete" '
        'OR protoPayload.methodName:"compute.routes.insert")'
    ),
    AlertNetworkChanges: (
        'resource.type="gce_network" AND (protoPayload.methodName:"compute.networks.insert" '
        'OR protoPayload.methodName:"compute.networks.patch" '
        'OR protoPayload.methodName:"compute.networks.delete" '
        'OR protoPayload.methodName:"compute.networks.removePeering" '
        'OR protoPayload.methodName:"compute.networks.addPeering")'
    ),
    AlertBucketIamChanges: (
        'resource.type="gcs_bucket" AND protoPayload.methodName="storage.setIamPermissions"'
    ),
    AlertSqlConfigChanges: 'protoPayload.methodName="cloudsql.instances.update"',
}


def _alert(metric: str, channels: bool = True, **extra: Any) -> Json:
    return {
        "name": "projects/x/alertPolicies/1",
        "displayName": "alert",
        "conditions": [
            {
                "conditionThreshold": {
                    "filter": f'metric.type="logging.googleapis.com/user/{metric}"'
                }
            }
        ],
        "notificationChannels": ["projects/x/notificationChannels/1"] if channels else [],
        **extra,
    }


def _api(
    check: type[LogMetricAlertCheck],
    project: str = "p1",
    *,
    metric: Json | None = None,
    alerts: list[Json] | None = None,
    api: FakeGcpApi | None = None,
) -> FakeGcpApi:
    api = api or api_with_projects("p1")
    api.set(
        "list_log_metrics", project, value=[metric or {"name": "m", "filter": CIS_FILTERS[check]}]
    )
    api.set("list_alert_policies", project, value=alerts if alerts is not None else [_alert("m")])
    return api


@pytest.mark.parametrize("check", list(CIS_FILTERS), ids=lambda c: c.metadata.id)
def test_cis_filter_with_alert_passes(check: type[LogMetricAlertCheck]) -> None:
    """REQ-0004-20"""
    findings = run_check(check, make_env(_api(check)))
    assert [(f.status, f.evidence["project"]) for f in findings] == [(Status.PASS, "p1")]


@pytest.mark.parametrize("check", list(CIS_FILTERS), ids=lambda c: c.metadata.id)
def test_missing_metric_fails(check: type[LogMetricAlertCheck]) -> None:
    """REQ-0004-20"""
    findings = run_check(check, make_env(api_with_projects("p1")))
    assert [f.status for f in findings] == [Status.FAIL]


def test_metric_in_monitoring_project_passes() -> None:
    """REQ-0004-01, REQ-0004-20"""
    check = AlertFirewallChanges
    api = _api(check, "central")
    findings = run_check(check, make_env(api, monitoring_project="central"))
    assert [(f.status, f.evidence["project"]) for f in findings] == [(Status.PASS, "central")]
    assert [f.status for f in run_check(check, make_env(api))] == [Status.FAIL]


def test_project_pass_does_not_query_monitoring_project() -> None:
    """REQ-0004-20"""
    check = AlertRouteChanges
    api = _api(check)
    run_check(check, make_env(api, monitoring_project="central"))
    assert ("list_log_metrics", "central") not in api.calls


def test_monitoring_project_error_does_not_hide_local_pass() -> None:
    """REQ-0004-20"""
    check = AlertRouteChanges
    api = _api(check)
    api.fail("list_log_metrics", "central", error=PermissionDeniedError("denied"))
    api.set("list_alert_policies", "p1", value=[_alert("m", channels=False)])
    findings = run_check(check, make_env(api, monitoring_project="central"))
    assert [f.status for f in findings] == [Status.ERROR]

    api.set("list_alert_policies", "p1", value=[_alert("m")])
    findings = run_check(check, make_env(api, monitoring_project="central"))
    assert [f.status for f in findings] == [Status.PASS]


def test_alert_without_channels_warns() -> None:
    """REQ-0004-20"""
    check = AlertSqlConfigChanges
    findings = run_check(check, make_env(_api(check, alerts=[_alert("m", channels=False)])))
    assert [f.status for f in findings] == [Status.WARN]


@pytest.mark.parametrize(
    ("metric", "alerts"),
    [
        ({"name": "m", "filter": CIS_FILTERS[AlertSqlConfigChanges], "disabled": True}, None),
        (None, [_alert("m", enabled=False)]),
        (None, []),
        (None, [_alert("m-other")]),
        ({"name": "m", "filter": 'protoPayload.methodName="cloudsql.instances.create"'}, None),
    ],
    ids=["metric-disabled", "alert-disabled", "no-alert", "other-metric", "token-missing"],
)
def test_unusable_metric_or_alert_fails(metric: Json | None, alerts: list[Json] | None) -> None:
    """REQ-0004-20"""
    check = AlertSqlConfigChanges
    findings = run_check(check, make_env(_api(check, metric=metric, alerts=alerts)))
    assert [f.status for f in findings] == [Status.FAIL]


def test_filter_matching_ignores_case_whitespace_and_quotes() -> None:
    """REQ-0004-20"""
    tokens = AlertBucketIamChanges.tokens
    assert metric_matches(
        {"filter": "resource.type = gcs_bucket AND STORAGE.setIamPermissions"}, tokens
    )
    assert not metric_matches({"filter": "resource.type=gcs_bucket"}, tokens)


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ({"conditionAbsent": {"filter": 'metric.type="logging.googleapis.com/user/m"'}}, True),
        (
            {
                "conditionMonitoringQueryLanguage": {
                    "query": "fetch x | metric 'logging.googleapis.com/user/m'"
                }
            },
            True,
        ),
        (
            {
                "conditionPrometheusQueryLanguage": {
                    "query": "sum(logging_googleapis_com:user_m) > 0"
                }
            },
            True,
        ),
        ({"conditionThreshold": {"filter": 'metric.type="logging.googleapis.com/user/m2"'}}, False),
        ({"conditionThreshold": {}}, False),
    ],
)
def test_alert_condition_kinds(condition: Json, expected: bool) -> None:
    """REQ-0004-20"""
    assert alert_references_metric({"conditions": [condition]}, "m") is expected


def test_every_check_shares_the_alert_logic() -> None:
    """REQ-0004-20"""
    checks: list[type[Check]] = list(CIS_FILTERS)
    assert all(issubclass(c, LogMetricAlertCheck) for c in checks)
    assert len({c.metadata.id for c in checks}) == 8
