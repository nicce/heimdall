"""Load balancer SSL policy checks (CIS GCP §3.11)."""

from __future__ import annotations

from collections.abc import Iterator

from heimdall.core import CheckMetadata, Finding, ScanContext, Severity, register
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from heimdall.providers.gcp.environment import Project

STRONG_TLS_VERSIONS = frozenset({"TLS_1_2", "TLS_1_3"})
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
