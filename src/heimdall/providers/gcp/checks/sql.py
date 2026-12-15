"""Cloud SQL checks (CIS GCP §6)."""

from __future__ import annotations

import ipaddress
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


@register
class NoIpv6WideAuthorizedNetworks(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.sql.no_ipv6_wide_authorized_networks",
        title="Cloud SQL instances do not allow IPv6 access from anywhere",
        description=(
            "Cloud SQL authorized networks must not include an IPv6-wide `/0` range, "
            "which Prowler's public-access check does not detect."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("6.5"),
        remediation=(
            "Remove IPv6-wide authorized networks and restrict access to approved addresses."
        ),
    )

    def evaluate_instance(self, instance: Json, resource: str) -> Finding:
        settings = instance.get("settings")
        if not isinstance(settings, dict) or not isinstance(settings.get("ipConfiguration"), dict):
            return self.skipped(
                resource,
                "Cloud SQL IP configuration is unavailable",
                {"missing_field": "settings.ipConfiguration"},
            )

        ip_configuration = settings["ipConfiguration"]
        authorized_networks = ip_configuration.get("authorizedNetworks", [])
        if not isinstance(authorized_networks, list):
            return self.warn(resource, "Could not interpret Cloud SQL authorized networks")

        wide_ranges: list[str] = []
        invalid_entries = 0
        for network in authorized_networks:
            if not isinstance(network, dict) or not isinstance(network.get("value"), str):
                invalid_entries += 1
                continue
            try:
                address_range = ipaddress.ip_network(network["value"], strict=False)
            except ValueError:
                invalid_entries += 1
                continue
            if address_range.version == 6 and address_range.prefixlen == 0:
                wide_ranges.append(network["value"])
        evidence = {"ipv6_wide_authorized_networks": wide_ranges}
        if wide_ranges:
            return self.failed(
                resource,
                "Cloud SQL allows connections from the entire IPv6 address space",
                evidence,
            )
        if invalid_entries:
            return self.warn(
                resource,
                "Could not interpret one or more Cloud SQL authorized networks",
                {"invalid_authorized_network_count": invalid_entries},
            )
        return self.passed(resource, "No IPv6-wide authorized network is configured", evidence)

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
