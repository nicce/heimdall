"""Logging checks (CIS GCP §2.1-2.3, §2.13)."""

from __future__ import annotations

from collections.abc import Iterator
from functools import partial

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.api import GcpApi, Json
from secassess.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from secassess.providers.gcp.environment import Project

REQUIRED_LOG_TYPES = frozenset({"DATA_READ", "DATA_WRITE"})
STORAGE_PREFIX = "storage.googleapis.com/"
LOG_BUCKET_PREFIX = "logging.googleapis.com/"


def _captures_all(sink: Json) -> bool:
    return not sink.get("disabled") and not str(sink.get("filter", "")).strip()


@register
class AuditLogsAllServices(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.logging.audit_logs_all_services",
        title="Data Access audit logs are enabled for all services",
        description=(
            "Each project, directly or through an ancestor, must have an allServices audit "
            "config with DATA_READ and DATA_WRITE and no exempted members."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("2.1"),
        remediation=(
            "Enable DATA_READ and DATA_WRITE audit logs for allServices at the organisation "
            "and remove exemptions."
        ),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            log_types: set[str] = set()
            exempted: set[str] = set()
            for resource in (project.resource, *project.ancestors):
                for config in api.get_iam_policy(resource).get("auditConfigs") or []:
                    if config.get("service") != "allServices":
                        continue
                    for log_config in config.get("auditLogConfigs") or []:
                        log_types.add(str(log_config.get("logType", "")))
                        exempted.update(log_config.get("exemptedMembers") or [])
            missing = sorted(REQUIRED_LOG_TYPES - log_types)
            evidence = {"log_types": sorted(log_types), "exempted_members": sorted(exempted)}
            if missing:
                yield self.failed(
                    project.resource, f"Audit log types not enabled: {', '.join(missing)}", evidence
                )
            elif exempted:
                yield self.failed(project.resource, "Audit config has exempted members", evidence)
            else:
                yield self.passed(project.resource, "Data Access audit logs enabled", evidence)

        yield from self.per_project(context, evaluate)


@register
class SinkAllLogs(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.logging.sink_all_logs",
        title="A log sink exports all log entries",
        description=(
            "Each project must be covered by an enabled sink with an empty filter, on the "
            "project itself or on an ancestor with includeChildren."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("2.3"),
        remediation="Create an aggregated organisation sink with includeChildren and no filter.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            for sink in api.list_sinks(project.resource):
                if _captures_all(sink):
                    yield self.passed(
                        project.resource,
                        f"Sink {sink.get('name')} exports all logs",
                        {"sink": sink.get("name"), "destination": sink.get("destination")},
                    )
                    return
            for ancestor in project.ancestors:
                for sink in api.list_sinks(ancestor):
                    if _captures_all(sink) and sink.get("includeChildren"):
                        yield self.passed(
                            project.resource,
                            f"Aggregated sink {ancestor}/sinks/{sink.get('name')} exports all logs",
                            {"sink": f"{ancestor}/sinks/{sink.get('name')}"},
                        )
                        return
            yield self.failed(project.resource, "No sink exports all log entries")

        yield from self.per_project(context, evaluate)


def _bucket_locked(api: GcpApi, destination: str) -> tuple[str, bool] | None:
    """Return ``(kind, locked)`` for storage and log bucket destinations, else ``None``."""
    if destination.startswith(STORAGE_PREFIX):
        bucket = api.get_storage_bucket(destination.removeprefix(STORAGE_PREFIX))
        return "Cloud Storage bucket", bool((bucket.get("retentionPolicy") or {}).get("isLocked"))
    if destination.startswith(LOG_BUCKET_PREFIX) and "/buckets/" in destination:
        bucket = api.get_log_bucket(destination.removeprefix(LOG_BUCKET_PREFIX))
        return "log bucket", bool(bucket.get("locked"))
    return None


@register
class SinkRetentionLocked(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.logging.sink_retention_locked",
        title="Log sink destinations have locked retention",
        description=(
            "Storage buckets and log buckets used as sink destinations must have a locked "
            "retention policy."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("2.4"),
        remediation="Configure and lock a retention policy on the destination bucket.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)
        api = env.api

        def evaluate_sink(resource: str, destination: str) -> Iterator[Finding]:
            result = _bucket_locked(api, destination)
            if result is None:
                return
            kind, locked = result
            evidence = {"destination": destination}
            if locked:
                yield self.passed(resource, f"Destination {kind} retention is locked", evidence)
            else:
                yield self.failed(resource, f"Destination {kind} retention is not locked", evidence)

        def evaluate(parent: str) -> Iterator[Finding]:
            for sink in api.list_sinks(parent):
                name = str(sink.get("name", ""))
                if name.startswith("_"):
                    continue
                resource = f"{parent}/sinks/{name}"
                destination = str(sink.get("destination", ""))
                yield from self.guarded(resource, partial(evaluate_sink, resource, destination))

        resources = [*env.hierarchy(), *(p.resource for p in env.projects())]
        yield from self.per_resource(resources, evaluate)


@register
class AssetInventoryEnabled(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.logging.asset_inventory_enabled",
        title="Cloud Asset Inventory is enabled",
        description="The Cloud Asset API must be enabled in each project.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("2.14"),
        remediation="Enable cloudasset.googleapis.com.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            service = api.get_service(project.id, "cloudasset.googleapis.com")
            if service.get("state") == "ENABLED":
                yield self.passed(project.resource, "Cloud Asset API is enabled")
            else:
                yield self.failed(project.resource, "Cloud Asset API is not enabled")

        yield from self.per_project(context, evaluate)
