"""Cloud SQL checks (CIS GCP §6)."""

from __future__ import annotations

from collections.abc import Iterator

from heimdall.core import CheckMetadata, Finding, ScanContext, Severity, register
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from heimdall.providers.gcp.environment import Project


@register
class DeletionProtection(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.sql.deletion_protection",
        title="Cloud SQL instances have deletion protection enabled",
        description=(
            "Instances must have settings.deletionProtectionEnabled. CIS marks this as manual, "
            "but the field is available in the API."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("6.9"),
        remediation="Enable deletion protection on the instance.",
    )

    def evaluate_instance(self, instance: Json, resource: str) -> Finding:
        if (instance.get("settings") or {}).get("deletionProtectionEnabled"):
            return self.passed(resource, "Deletion protection is enabled")
        return self.failed(resource, "Deletion protection is disabled")

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            instances = api.list_sql_instances(project.id)
            for instance in instances:
                resource = f"projects/{project.id}/instances/{instance.get('name')}"
                yield self.evaluate_instance(instance, resource)
            if not instances:
                yield self.passed(project.resource, "No applicable Cloud SQL instances")

        yield from self.per_project(context, evaluate)
