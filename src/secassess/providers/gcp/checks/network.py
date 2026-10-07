"""VPC network checks (CIS GCP §2.12, §3.1, §3.2, §3.6-3.8)."""

from __future__ import annotations

from collections.abc import Iterator

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from secassess.providers.gcp.environment import Project

TCP_PROTOCOLS = frozenset({"tcp", "6", "all"})
INTERNET_SOURCES = frozenset({"0.0.0.0/0", "::/0"})
CHECKED_SUBNET_PURPOSES = frozenset({"", "PRIVATE", "PRIVATE_RFC_1918"})


def _last(url: str) -> str:
    return url.rstrip("/").rsplit("/", 1)[-1]


def network_key(url: str) -> str:
    """Normalise a network URL to ``projects/P/global/networks/N``."""
    marker = "projects/"
    index = url.find(marker)
    return url[index:] if index >= 0 else url


def _port_matches(spec: str, port: int) -> bool:
    low, sep, high = spec.partition("-")
    try:
        return int(low) <= port <= int(high if sep else low)
    except ValueError:
        return False


def exposes_tcp_port(rule: Json, port: int) -> bool:
    """True if an enabled ingress allow rule opens TCP ``port`` to the internet."""
    if rule.get("disabled") or rule.get("direction", "INGRESS") != "INGRESS":
        return False
    if not INTERNET_SOURCES & set(rule.get("sourceRanges") or []):
        return False
    for allowed in rule.get("allowed") or []:
        if str(allowed.get("IPProtocol", "")).lower() not in TCP_PROTOCOLS:
            continue
        ports = allowed.get("ports")
        if not ports or any(_port_matches(str(p), port) for p in ports):
            return True
    return False


@register
class DnsLogging(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.network.dns_logging",
        title="Cloud DNS logging is enabled for all VPC networks",
        description="Each VPC network must be attached to a DNS server policy with logging.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("2.13"),
        remediation="Create or update a DNS server policy with logging enabled for the network.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            networks = api.list_networks(project.id)
            logged = {
                network_key(str(n.get("networkUrl", "")))
                for policy in api.list_dns_policies(project.id)
                if policy.get("enableLogging")
                for n in policy.get("networks") or []
            }
            for network in networks:
                resource = network_key(str(network.get("selfLink", network.get("name", ""))))
                if resource in logged:
                    yield self.passed(resource, "DNS logging is enabled")
                else:
                    yield self.failed(resource, "No DNS policy with logging is attached")
            if not networks:
                yield self.passed(project.resource, "No VPC networks")

        yield from self.per_project(context, evaluate)


@register
class NoDefaultNetwork(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.network.no_default_network",
        title="The default network does not exist",
        description="Projects must not contain the auto-created network named 'default'.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("3.1"),
        remediation=("Delete the default network and enforce compute.skipDefaultNetworkCreation."),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            names = {str(n.get("name")) for n in api.list_networks(project.id)}
            if "default" in names:
                yield self.failed(project.resource, "The default network exists")
            else:
                yield self.passed(project.resource, "No default network")

        yield from self.per_project(context, evaluate)


@register
class NoLegacyNetworks(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.network.no_legacy_networks",
        title="Legacy networks do not exist",
        description="Legacy (non-subnet) VPC networks must not be used.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("3.2"),
        remediation="Migrate workloads to a subnet-mode VPC network and delete the legacy one.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            networks = api.list_networks(project.id)
            for network in networks:
                resource = network_key(str(network.get("selfLink", network.get("name", ""))))
                if "IPv4Range" in network:
                    yield self.failed(resource, "Network is a legacy network")
                else:
                    yield self.passed(resource, "Network is not a legacy network")
            if not networks:
                yield self.passed(project.resource, "No VPC networks")

        yield from self.per_project(context, evaluate)


class _InternetPortCheck(GcpCheck):
    port: int
    service: str

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            found = False
            for rule in api.list_firewalls(project.id):
                if exposes_tcp_port(rule, self.port):
                    found = True
                    yield self.failed(
                        f"projects/{project.id}/global/firewalls/{rule.get('name')}",
                        f"Firewall rule allows {self.service} (TCP {self.port}) from the internet",
                        {
                            "network": _last(str(rule.get("network", ""))),
                            "source_ranges": rule.get("sourceRanges", []),
                            "allowed": rule.get("allowed", []),
                        },
                    )
            if not found:
                yield self.passed(
                    project.resource, f"No firewall rule allows {self.service} from the internet"
                )

        yield from self.per_project(context, evaluate)


@register
class NoSshFromInternet(_InternetPortCheck):
    port = 22
    service = "SSH"
    metadata = CheckMetadata(
        id="gcp.network.no_ssh_from_internet",
        title="SSH is not allowed from the internet",
        description="Firewall rules must not allow TCP 22 from 0.0.0.0/0 or ::/0.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("3.6"),
        remediation="Restrict the source ranges, or use IAP TCP forwarding (35.235.240.0/20).",
    )


@register
class NoRdpFromInternet(_InternetPortCheck):
    port = 3389
    service = "RDP"
    metadata = CheckMetadata(
        id="gcp.network.no_rdp_from_internet",
        title="RDP is not allowed from the internet",
        description="Firewall rules must not allow TCP 3389 from 0.0.0.0/0 or ::/0.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("3.7"),
        remediation="Restrict the source ranges, or use IAP TCP forwarding (35.235.240.0/20).",
    )


def flow_log_gaps(subnet: Json) -> list[str]:
    """Return deviations from the recommended flow log configuration."""
    config = subnet.get("logConfig") or {}
    gaps = []
    if config.get("aggregationInterval", "INTERVAL_5_SEC") != "INTERVAL_5_SEC":
        gaps.append(f"aggregationInterval={config['aggregationInterval']}")
    if float(config.get("flowSampling", 0.5)) < 1:
        gaps.append(f"flowSampling={config.get('flowSampling', 0.5)}")
    if config.get("metadata", "INCLUDE_ALL_METADATA") != "INCLUDE_ALL_METADATA":
        gaps.append(f"metadata={config['metadata']}")
    if config.get("filterExpr"):
        gaps.append("filterExpr set")
    return gaps


@register
class SubnetFlowLogs(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.network.subnet_flow_logs",
        title="VPC flow logs are enabled on every subnet",
        description=(
            "Private subnets must have flow logs enabled, ideally with a 5 s interval, "
            "100 % sampling, all metadata and no filter expression."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("3.10"),
        remediation=(
            "Enable flow logs with aggregationInterval INTERVAL_5_SEC, flowSampling 1.0 "
            "and metadata INCLUDE_ALL_METADATA."
        ),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            checked = 0
            for subnet in api.list_subnetworks(project.id):
                if str(subnet.get("purpose", "")) not in CHECKED_SUBNET_PURPOSES:
                    continue
                checked += 1
                resource = (
                    f"projects/{project.id}/regions/{_last(str(subnet.get('region', '')))}"
                    f"/subnetworks/{subnet.get('name')}"
                )
                enabled = (subnet.get("logConfig") or {}).get(
                    "enable", subnet.get("enableFlowLogs", False)
                )
                if not enabled:
                    yield self.failed(resource, "Flow logs are disabled")
                    continue
                gaps = flow_log_gaps(subnet)
                if gaps:
                    yield self.warn(
                        resource, f"Flow logs enabled but not at full fidelity: {', '.join(gaps)}"
                    )
                else:
                    yield self.passed(resource, "Flow logs enabled at full fidelity")
            if not checked:
                yield self.passed(project.resource, "No private subnets")

        yield from self.per_project(context, evaluate)
