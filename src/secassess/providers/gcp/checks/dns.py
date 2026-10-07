"""Cloud DNS checks (CIS GCP §3.3-3.5)."""

from __future__ import annotations

from collections.abc import Iterator

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from secassess.providers.gcp.environment import Project


def _public(zone: Json) -> bool:
    return str(zone.get("visibility", "public")).lower() == "public"


def _dnssec_on(zone: Json) -> bool:
    return str((zone.get("dnssecConfig") or {}).get("state", "off")).lower() == "on"


def _zone_resource(project: Project, zone: Json) -> str:
    return f"projects/{project.id}/managedZones/{zone.get('name')}"


@register
class DnssecEnabled(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.dns.dnssec_enabled",
        title="DNSSEC is enabled for public Cloud DNS zones",
        description="Public managed zones must have DNSSEC turned on.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("3.3"),
        remediation="Turn on DNSSEC for the zone and publish the DS record at the registrar.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            zones = [z for z in api.list_managed_zones(project.id) if _public(z)]
            for zone in zones:
                if _dnssec_on(zone):
                    yield self.passed(_zone_resource(project, zone), "DNSSEC is on")
                else:
                    yield self.failed(_zone_resource(project, zone), "DNSSEC is off")
            if not zones:
                yield self.passed(project.resource, "No public managed zones")

        yield from self.per_project(context, evaluate)


@register
class DnssecNoRsaSha1(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.dns.dnssec_no_rsasha1",
        title="DNSSEC does not use RSASHA1",
        description="DNSSEC key-signing and zone-signing keys must not use RSASHA1.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("3.4", "3.5"),
        remediation="Use a stronger DNSSEC algorithm such as ECDSAP256SHA256 for the zone.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            zones = [z for z in api.list_managed_zones(project.id) if _public(z) and _dnssec_on(z)]
            for zone in zones:
                specs = (zone.get("dnssecConfig") or {}).get("defaultKeySpecs") or []
                weak = sorted(
                    str(s.get("keyType"))
                    for s in specs
                    if str(s.get("algorithm", "")).lower() == "rsasha1"
                )
                if weak:
                    yield self.failed(
                        _zone_resource(project, zone),
                        f"RSASHA1 used for: {', '.join(weak)}",
                        {"key_types": weak},
                    )
                else:
                    yield self.passed(_zone_resource(project, zone), "No RSASHA1 keys")
            if not zones:
                yield self.passed(project.resource, "No DNSSEC-enabled public zones")

        yield from self.per_project(context, evaluate)
