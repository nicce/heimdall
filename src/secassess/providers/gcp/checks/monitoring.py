"""Log metric filter and alert checks (CIS GCP §2.5-2.12)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.api import GcpApi, Json
from secassess.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from secassess.providers.gcp.environment import Project
from secassess.providers.gcp.errors import GcpApiError

USER_METRIC_PREFIX = "logging.googleapis.com/user/"
PROMQL_METRIC_PREFIX = "logging_googleapis_com:user_"
_IGNORED = re.compile(r"[\s\"']")
_METRIC_NAME_CHAR = re.compile(r"[\w.\-/]")
_PROMQL_INVALID = re.compile(r"[^A-Za-z0-9_]")
CONDITION_KEYS = (
    ("conditionThreshold", "filter"),
    ("conditionAbsent", "filter"),
    ("conditionMonitoringQueryLanguage", "query"),
    ("conditionPrometheusQueryLanguage", "query"),
)
MATCHING_LIMITATION = (
    " Filters are matched on required tokens, so an extra restrictive AND clause is not detected."
)


def normalise_filter(text: str) -> str:
    return _IGNORED.sub("", text.lower())


def metric_matches(metric: Json, tokens: tuple[str, ...]) -> bool:
    """True if ``metric`` is enabled and its filter contains every required token."""
    if metric.get("disabled"):
        return False
    text = normalise_filter(str(metric.get("filter", "")))
    return all(token in text for token in tokens)


def _references(text: str, needle: str) -> bool:
    start = text.find(needle)
    while start >= 0:
        end = start + len(needle)
        if end >= len(text) or not _METRIC_NAME_CHAR.match(text[end]):
            return True
        start = text.find(needle, start + 1)
    return False


def alert_references_metric(policy: Json, metric_name: str) -> bool:
    """True if ``policy`` is enabled and a condition uses the log-based metric."""
    if policy.get("enabled") is False:
        return False
    promql = PROMQL_METRIC_PREFIX + _PROMQL_INVALID.sub("_", metric_name)
    for condition in policy.get("conditions") or []:
        for kind, field in CONDITION_KEYS:
            text = str((condition.get(kind) or {}).get(field, ""))
            if _references(text, USER_METRIC_PREFIX + metric_name) or _references(text, promql):
                return True
    return False


@dataclass(frozen=True, slots=True)
class _Match:
    project: str
    metric: str
    policy: str
    notified: bool

    def evidence(self) -> dict[str, object]:
        return {"project": self.project, "metric": self.metric, "alert_policy": self.policy}


def _matches_in(api: GcpApi, project_id: str, tokens: tuple[str, ...]) -> tuple[list[_Match], int]:
    """Alerts on matching metrics in ``project_id`` and the number of matching metrics."""
    metrics = [m for m in api.list_log_metrics(project_id) if metric_matches(m, tokens)]
    if not metrics:
        return [], 0
    policies = api.list_alert_policies(project_id)
    found = [
        _Match(
            project_id,
            str(metric.get("name", "")),
            str(policy.get("displayName") or policy.get("name", "")),
            bool(policy.get("notificationChannels")),
        )
        for metric in metrics
        for policy in policies
        if alert_references_metric(policy, str(metric.get("name", "")))
    ]
    return found, len(metrics)


class LogMetricAlertCheck(GcpCheck):
    """A log-based metric with the CIS filter and an alert must exist (REQ-0004-20)."""

    tokens: tuple[str, ...]
    event: str

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            candidates = [project.id]
            if env.monitoring_project and env.monitoring_project != project.id:
                candidates.append(env.monitoring_project)
            matches: list[_Match] = []
            metrics: dict[str, int] = {}
            errors: list[GcpApiError] = []
            for candidate in candidates:
                try:
                    found, count = _matches_in(env.api, candidate, self.tokens)
                except GcpApiError as exc:
                    errors.append(exc)
                    continue
                matches.extend(found)
                if count:
                    metrics[candidate] = count
                if any(m.notified for m in found):
                    break
            notified = [m for m in matches if m.notified]
            if notified:
                yield self.passed(
                    project.resource, f"Alert on {self.event} exists", notified[0].evidence()
                )
            elif errors:
                raise errors[0]
            elif matches:
                yield self.warn(
                    project.resource,
                    f"Alert on {self.event} has no notification channels",
                    matches[0].evidence(),
                )
            elif metrics:
                yield self.failed(
                    project.resource,
                    f"Log metric for {self.event} exists but no enabled alert uses it",
                    {"metrics_by_project": metrics},
                )
            else:
                yield self.failed(
                    project.resource,
                    f"No log metric and alert for {self.event}",
                    {"searched_projects": candidates},
                )

        yield from self.per_project(context, evaluate)


def _metadata(check_id: str, cis_id: str, severity: Severity, event: str) -> CheckMetadata:
    return CheckMetadata(
        id=f"gcp.monitoring.{check_id}",
        title=f"A log metric filter and alert exist for {event}",
        description=(
            f"A log-based metric with the CIS filter for {event}, and an enabled alert "
            "policy with notification channels on it, must exist in the project or in the "
            "central monitoring project (--monitoring-project)." + MATCHING_LIMITATION
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=severity,
        references=cis(cis_id),
        remediation=(
            f"Create a log-based metric with the CIS {cis_id} filter and an alert policy "
            "with notification channels that fires when it is above 0."
        ),
    )


@register
class AlertProjectOwnershipChanges(LogMetricAlertCheck):
    event = "project ownership assignments and changes"
    tokens = (
        "protopayload.servicename=cloudresourcemanager.googleapis.com",
        "projectownership",
        "projectownerinvitee",
        "bindingdeltas.action=remove",
        "bindingdeltas.action=add",
        "bindingdeltas.role=roles/owner",
    )
    metadata = _metadata("alert_project_ownership_changes", "2.5", Severity.MEDIUM, event)


@register
class AlertAuditConfigChanges(LogMetricAlertCheck):
    event = "audit configuration changes"
    tokens = (
        "protopayload.methodname=setiampolicy",
        "protopayload.servicedata.policydelta.auditconfigdeltas:*",
    )
    metadata = _metadata("alert_audit_config_changes", "2.6", Severity.MEDIUM, event)


@register
class AlertCustomRoleChanges(LogMetricAlertCheck):
    event = "custom role changes"
    tokens = (
        "resource.type=iam_role",
        "google.iam.admin.v1.createrole",
        "google.iam.admin.v1.deleterole",
        "google.iam.admin.v1.updaterole",
        "google.iam.admin.v1.undeleterole",
    )
    metadata = _metadata("alert_custom_role_changes", "2.7", Severity.LOW, event)


@register
class AlertFirewallChanges(LogMetricAlertCheck):
    event = "VPC firewall rule changes"
    tokens = (
        "resource.type=gce_firewall_rule",
        "compute.firewalls.patch",
        "compute.firewalls.insert",
        "compute.firewalls.delete",
    )
    metadata = _metadata("alert_firewall_changes", "2.8", Severity.LOW, event)


@register
class AlertRouteChanges(LogMetricAlertCheck):
    event = "VPC route changes"
    tokens = ("resource.type=gce_route", "compute.routes.delete", "compute.routes.insert")
    metadata = _metadata("alert_route_changes", "2.9", Severity.LOW, event)


@register
class AlertNetworkChanges(LogMetricAlertCheck):
    event = "VPC network changes"
    tokens = (
        "resource.type=gce_network",
        "compute.networks.insert",
        "compute.networks.patch",
        "compute.networks.delete",
        "compute.networks.removepeering",
        "compute.networks.addpeering",
    )
    metadata = _metadata("alert_network_changes", "2.10", Severity.LOW, event)


@register
class AlertBucketIamChanges(LogMetricAlertCheck):
    event = "Cloud Storage IAM permission changes"
    tokens = ("resource.type=gcs_bucket", "storage.setiampermissions")
    metadata = _metadata("alert_bucket_iam_changes", "2.11", Severity.LOW, event)


@register
class AlertSqlConfigChanges(LogMetricAlertCheck):
    event = "SQL instance configuration changes"
    tokens = ("protopayload.methodname=cloudsql.instances.update",)
    metadata = _metadata("alert_sql_config_changes", "2.12", Severity.LOW, event)
