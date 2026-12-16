"""Load balancer SSL policy checks (CIS GCP §3.11)."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator

from heimdall.core import CheckMetadata, Finding, ScanContext, Severity, register
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from heimdall.providers.gcp.environment import Project

STRONG_TLS_VERSIONS = frozenset({"TLS_1_2", "TLS_1_3"})
MANAGEMENT_PORTS = frozenset({22, 3389})
WEAK_CIPHER_FEATURES = frozenset(
    {
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
        "TLS_RSA_WITH_AES_256_CBC_SHA",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    }
)


def network_key(url: str) -> str:
    """Normalise a network URL to ``projects/P/global/networks/N``."""
    marker = "projects/"
    index = url.find(marker)
    return url[index:] if index >= 0 else url


def _canonical_network_resource(url: str) -> str | None:
    resource = network_key(url).strip("/")
    parts = resource.split("/")
    if (
        len(parts) == 5
        and parts[0] == "projects"
        and parts[1]
        and parts[2] == "global"
        and parts[3] == "networks"
        and parts[4]
    ):
        return resource
    return None


def _internet_source_ranges(rule: Json) -> tuple[list[str], bool]:
    source_ranges = rule.get("sourceRanges")
    if source_ranges is None or source_ranges == []:
        has_source_selectors = bool(rule.get("sourceTags") or rule.get("sourceServiceAccounts"))
        return (["0.0.0.0/0"] if not has_source_selectors else []), False
    if not isinstance(source_ranges, list):
        return [], True

    internet_ranges: list[str] = []
    invalid = False
    for source in source_ranges:
        if not isinstance(source, str):
            invalid = True
            continue
        try:
            address_range = ipaddress.ip_network(source, strict=False)
        except ValueError:
            invalid = True
            continue
        if address_range.prefixlen == 0:
            internet_ranges.append(source)
    return internet_ranges, invalid


def _numeric_tcp_management_ports(allowed: Json) -> tuple[set[int], bool]:
    ports = allowed.get("ports")
    if ports is None or ports == []:
        return set(MANAGEMENT_PORTS), False
    if not isinstance(ports, list):
        return set(), True

    exposed: set[int] = set()
    invalid = False
    for entry in ports:
        if not isinstance(entry, str):
            invalid = True
            continue
        bounds = entry.split("-", 1)
        if len(bounds) > 2:
            invalid = True
            continue
        try:
            lower = int(bounds[0])
            upper = int(bounds[-1])
        except ValueError:
            invalid = True
            continue
        if lower < 0 or upper > 65535 or lower > upper:
            invalid = True
            continue
        exposed.update(port for port in MANAGEMENT_PORTS if lower <= port <= upper)
    return exposed, invalid


def ssl_policy_problem(policy: Json) -> str | None:
    """Return why an SSL policy is weak (REQ-0004-21), or ``None``."""
    profile = str(policy.get("profile", "COMPATIBLE")).upper()
    min_tls = str(policy.get("minTlsVersion", "TLS_1_0")).upper()
    if profile == "RESTRICTED":
        return None
    if profile == "MODERN":
        return None if min_tls in STRONG_TLS_VERSIONS else f"MODERN profile with {min_tls}"
    if profile == "CUSTOM":
        weak = sorted(WEAK_CIPHER_FEATURES & set(policy.get("enabledFeatures") or []))
        return f"CUSTOM profile enables weak ciphers: {', '.join(weak)}" if weak else None
    return f"{profile} profile"


@register
class SslPolicyStrong(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.network.ssl_policy_strong",
        title="HTTPS and SSL proxy load balancers do not use weak cipher suites",
        description=(
            "Target HTTPS and SSL proxies must use an SSL policy with the RESTRICTED profile, "
            "the MODERN profile with TLS 1.2 or later, or a CUSTOM profile without weak "
            "ciphers. Proxies without a policy use the GCP default, which allows TLS 1.0."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("3.11"),
        remediation=(
            "Attach an SSL policy with the MODERN profile and minimum TLS 1.2, or the "
            "RESTRICTED profile, to every target HTTPS and SSL proxy."
        ),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            proxies = api.list_target_https_proxies(project.id) + api.list_target_ssl_proxies(
                project.id
            )
            if not proxies:
                yield self.passed(project.resource, "No target HTTPS or SSL proxies")
                return
            policies = {
                network_key(str(p.get("selfLink", ""))): p
                for p in api.list_ssl_policies(project.id)
            }
            for proxy in proxies:
                resource = network_key(str(proxy.get("selfLink", proxy.get("name", ""))))
                attached = proxy.get("sslPolicy")
                if not attached:
                    yield self.failed(resource, "No SSL policy; the GCP default allows TLS 1.0")
                    continue
                key = network_key(str(attached))
                evidence = {"ssl_policy": key}
                policy = policies.get(key)
                if policy is None:
                    yield self.warn(resource, "SSL policy could not be resolved", evidence)
                    continue
                problem = ssl_policy_problem(policy)
                if problem:
                    yield self.failed(resource, f"Weak SSL policy: {problem}", evidence)
                else:
                    yield self.passed(resource, "Strong SSL policy", evidence)

        yield from self.per_project(context, evaluate)


@register
class NoNumericTcpSshRdpFromInternet(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.network.no_numeric_tcp_ssh_rdp_from_internet",
        title="Numeric TCP firewall rules do not expose SSH or RDP to the internet",
        description=(
            "Enabled ingress allow rules using numeric IP protocol 6 must not expose "
            "SSH or RDP to IPv4 or IPv6 internet sources."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("3.6", "3.7"),
        remediation=(
            "Remove the internet source range or restrict the rule to approved management networks."
        ),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            findings = False
            for rule in api.list_firewalls(project.id):
                if rule.get("disabled") is True:
                    continue
                if str(rule.get("direction", "INGRESS")).upper() != "INGRESS":
                    continue
                resource = (
                    str(rule.get("selfLink"))
                    if rule.get("selfLink")
                    else f"projects/{project.id}/global/firewalls/{rule.get('name') or 'unknown'}"
                )
                source_ranges, invalid_sources = _internet_source_ranges(rule)
                if invalid_sources:
                    findings = True
                    yield self.warn(
                        resource,
                        "Could not interpret one or more firewall source ranges",
                    )
                if not source_ranges:
                    continue

                allowed = rule.get("allowed") or []
                if not isinstance(allowed, list):
                    findings = True
                    yield self.warn(
                        resource,
                        "Could not interpret firewall allowed protocols",
                        {"source_ranges": source_ranges},
                    )
                    continue

                exposed: set[int] = set()
                invalid_ports = False
                for entry in allowed:
                    if not isinstance(entry, dict):
                        invalid_ports = True
                        continue
                    protocol = entry.get("IPProtocol")
                    if str(protocol) != "6":
                        continue
                    ports, invalid = _numeric_tcp_management_ports(entry)
                    exposed.update(ports)
                    invalid_ports = invalid_ports or invalid

                evidence = {
                    "protocol": 6,
                    "source_ranges": source_ranges,
                    "exposed_ports": sorted(exposed),
                }
                if exposed:
                    findings = True
                    yield self.failed(
                        resource,
                        "Numeric TCP protocol exposes SSH or RDP to the internet",
                        evidence,
                    )
                elif invalid_ports:
                    findings = True
                    yield self.warn(
                        resource,
                        "Could not interpret one or more numeric TCP port entries",
                        evidence,
                    )

            if not findings:
                yield self.passed(project.resource, "No numeric TCP SSH/RDP exposure found")

        yield from self.per_project(context, evaluate)


@register
class DnsLoggingProjectScoped(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.network.dns_logging_project_scoped",
        title="VPC networks use project-matched DNS policies with logging",
        description=(
            "Each VPC network must match a DNS policy by its full project-scoped "
            "network URL, and that policy must have logging enabled."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("2.13"),
        remediation="Attach a DNS policy with logging enabled to each VPC network.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            networks = api.list_networks(project.id)
            if not networks:
                yield self.passed(project.resource, "No VPC networks require DNS policies")
                return

            policies = api.list_dns_policies(project.id)
            for network in networks:
                resource = _canonical_network_resource(str(network.get("selfLink") or ""))
                if resource is None:
                    yield self.skipped(
                        project.resource,
                        "VPC network has no canonical project-scoped identity",
                        {"network_name": str(network.get("name") or "")},
                    )
                    continue

                matching = [
                    policy
                    for policy in policies
                    if any(
                        isinstance(association, dict)
                        and _canonical_network_resource(str(association.get("networkUrl") or ""))
                        == resource
                        for association in policy.get("networks") or []
                    )
                ]
                evidence = {"network": resource}
                if any(policy.get("enableLogging") is True for policy in matching):
                    yield self.passed(
                        resource, "A matching DNS policy has logging enabled", evidence
                    )
                else:
                    yield self.failed(
                        resource,
                        "No project-matched DNS policy with logging enabled",
                        evidence,
                    )

        yield from self.per_project(context, evaluate)
