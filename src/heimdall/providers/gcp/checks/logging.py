"""Audit logging checks (CIS GCP §2)."""

from __future__ import annotations

from collections.abc import Iterator

from heimdall.core import CheckMetadata, Finding, ScanContext, Severity, register
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from heimdall.providers.gcp.environment import Project

REQUIRED_LOG_TYPES = frozenset({"DATA_READ", "DATA_WRITE"})


def _audit_config_data(config: Json) -> tuple[set[str], set[str]] | None:
    is_all_services = config.get("service") == "allServices"
    audit_log_configs = config.get("auditLogConfigs") or []
    if not isinstance(audit_log_configs, list):
        return None
    log_types: set[str] = set()
    exempted_members: set[str] = set()
    for audit_config in audit_log_configs:
        if not isinstance(audit_config, dict):
            return None
        log_type = audit_config.get("logType")
        if not isinstance(log_type, str):
            return None
        if is_all_services:
            log_types.add(log_type)
        members = audit_config.get("exemptedMembers") or []
        if not isinstance(members, list) or not all(isinstance(member, str) for member in members):
            return None
        if log_type in REQUIRED_LOG_TYPES:
            exempted_members.update(members)

    return log_types, exempted_members


def _all_services_audit_data(policy: Json) -> tuple[set[str], set[str]] | None:
    audit_configs = policy.get("auditConfigs") or []
    if not isinstance(audit_configs, list):
        return None

    log_types: set[str] = set()
    exempted_members: set[str] = set()
    for config in audit_configs:
        if not isinstance(config, dict):
            return None
        data = _audit_config_data(config)
        if data is None:
            return None
        configured_types, exemptions = data
        log_types.update(configured_types)
        exempted_members.update(exemptions)

    return log_types, exempted_members


@register
class RequiredAuditLogs(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.logging.required_audit_logs",
        title="Data Access audit logs are enabled for all services",
        description=(
            "The project or an ancestor must enable DATA_READ and DATA_WRITE audit "
            "logging for all services without exempted members."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("2.1"),
        remediation=(
            "Configure an `allServices` audit config with DATA_READ and DATA_WRITE "
            "logging, and remove exempted members."
        ),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            policy_resources = (project.resource, *project.ancestors)
            log_types: set[str] = set()
            exempted_members: set[str] = set()
            for resource in policy_resources:
                data = _all_services_audit_data(api.get_iam_policy(resource))
                if data is None:
                    yield self.warn(
                        project.resource,
                        "Could not interpret an IAM audit configuration",
                        {"policy_resource": resource},
                    )
                    return
                configured_types, exemptions = data
                log_types.update(configured_types)
                exempted_members.update(exemptions)

            missing_types = REQUIRED_LOG_TYPES - log_types
            evidence = {
                "policy_resources": list(policy_resources),
                "configured_log_types": sorted(log_types),
                "missing_log_types": sorted(missing_types),
                "exempted_member_count": len(exempted_members),
            }
            if missing_types or exempted_members:
                yield self.failed(
                    project.resource,
                    "Required Data Access audit logging is incomplete or has exemptions",
                    evidence,
                )
            else:
                yield self.passed(
                    project.resource,
                    "DATA_READ and DATA_WRITE audit logs are enabled for all services",
                    evidence,
                )

        yield from self.per_project(context, evaluate)
