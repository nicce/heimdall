"""PASS/FAIL tests for network and DNS checks."""

from __future__ import annotations

import pytest

from heimdall.core import Status
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.network import (
    DnsLoggingProjectScoped,
    NoNumericTcpSshRdpFromInternet,
    SslPolicyStrong,
    ssl_policy_problem,
)
from tests.providers.gcp.fake import api_with_projects, make_env, run_check, statuses

COMPUTE = "https://www.googleapis.com/compute/v1/projects/p1"


@pytest.mark.parametrize(
    ("policy", "weak"),
    [
        ({"profile": "RESTRICTED"}, False),
        ({"profile": "MODERN", "minTlsVersion": "TLS_1_2"}, False),
        ({"profile": "MODERN", "minTlsVersion": "TLS_1_3"}, False),
        ({"profile": "MODERN", "minTlsVersion": "TLS_1_0"}, True),
        ({"profile": "MODERN"}, True),
        ({"profile": "COMPATIBLE", "minTlsVersion": "TLS_1_2"}, True),
        (
            {"profile": "CUSTOM", "enabledFeatures": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]},
            False,
        ),
        ({"profile": "CUSTOM", "enabledFeatures": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]}, True),
        ({}, True),
    ],
)
def test_ssl_policy_profiles(policy: Json, weak: bool) -> None:
    """REQ-0004-21"""
    assert (ssl_policy_problem(policy) is not None) is weak


def test_ssl_policy_strong() -> None:
    """REQ-0004-21, REQ-0004-24"""
    api = api_with_projects("p1")
    api.set(
        "list_target_https_proxies",
        "p1",
        value=[
            {
                "selfLink": f"{COMPUTE}/global/targetHttpsProxies/strong",
                "sslPolicy": f"{COMPUTE}/global/sslPolicies/modern",
            },
            {
                "selfLink": f"{COMPUTE}/global/targetHttpsProxies/weak",
                "sslPolicy": f"{COMPUTE}/global/sslPolicies/compat",
            },
            {"selfLink": f"{COMPUTE}/global/targetHttpsProxies/default"},
            {
                "selfLink": f"{COMPUTE}/global/targetHttpsProxies/unknown",
                "sslPolicy": f"{COMPUTE}/global/sslPolicies/gone",
            },
        ],
    )
    api.set(
        "list_target_ssl_proxies",
        "p1",
        value=[
            {
                "selfLink": f"{COMPUTE}/global/targetSslProxies/ssl",
                "sslPolicy": f"{COMPUTE}/regions/r/sslPolicies/restricted",
            }
        ],
    )
    api.set(
        "list_ssl_policies",
        "p1",
        value=[
            {
                "selfLink": f"{COMPUTE}/global/sslPolicies/modern",
                "profile": "MODERN",
                "minTlsVersion": "TLS_1_2",
            },
            {"selfLink": f"{COMPUTE}/global/sslPolicies/compat", "profile": "COMPATIBLE"},
            {"selfLink": f"{COMPUTE}/regions/r/sslPolicies/restricted", "profile": "RESTRICTED"},
        ],
    )
    findings = {
        f.resource.rsplit("/", 1)[-1]: f.status for f in run_check(SslPolicyStrong, make_env(api))
    }
    assert findings == {
        "strong": Status.PASS,
        "weak": Status.FAIL,
        "default": Status.FAIL,
        "unknown": Status.WARN,
        "ssl": Status.PASS,
    }
    assert statuses(run_check(SslPolicyStrong, make_env(api_with_projects("p1")))) == [Status.PASS]


def test_numeric_protocol_firewall_rules_cover_public_ssh_and_rdp() -> None:
    """REQ-0022-02"""
    api = api_with_projects("p1").set(
        "list_firewalls",
        "p1",
        value=[
            {
                "name": "ssh-ipv4",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "6", "ports": ["22"]}],
            },
            {
                "name": "rdp-ipv6",
                "sourceRanges": ["::/0"],
                "allowed": [{"IPProtocol": 6, "ports": ["3380-3389"]}],
            },
            {
                "name": "expanded-ipv6",
                "sourceRanges": ["0:0:0:0:0:0:0:0/0"],
                "allowed": [{"IPProtocol": "6", "ports": ["22"]}],
            },
            {
                "name": "disabled",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "6", "ports": ["22"]}],
                "disabled": True,
            },
            {
                "name": "egress",
                "direction": "EGRESS",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "6", "ports": ["3389"]}],
            },
            {
                "name": "named-protocol",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
            },
            {
                "name": "deny-only",
                "sourceRanges": ["0.0.0.0/0"],
                "denied": [{"IPProtocol": "6", "ports": ["22"]}],
            },
            {
                "name": "default-source",
                "allowed": [{"IPProtocol": "6", "ports": ["22"]}],
            },
            {
                "name": "empty-default-source",
                "sourceRanges": [],
                "allowed": [{"IPProtocol": "6", "ports": ["3389"]}],
            },
            {
                "name": "tag-selected-source",
                "sourceTags": ["internal"],
                "allowed": [{"IPProtocol": "6", "ports": ["22"]}],
            },
            {
                "name": "service-account-selected-source",
                "sourceServiceAccounts": ["node@p1.iam.gserviceaccount.com"],
                "allowed": [{"IPProtocol": "6", "ports": ["3389"]}],
            },
        ],
    )

    findings = run_check(NoNumericTcpSshRdpFromInternet, make_env(api))

    assert {finding.resource.rsplit("/", 1)[-1]: finding.status for finding in findings} == {
        "ssh-ipv4": Status.FAIL,
        "rdp-ipv6": Status.FAIL,
        "expanded-ipv6": Status.FAIL,
        "default-source": Status.FAIL,
        "empty-default-source": Status.FAIL,
    }
    ssh_finding = next(finding for finding in findings if finding.resource.endswith("ssh-ipv4"))
    assert ssh_finding.evidence["exposed_ports"] == [22]


def test_numeric_protocol_firewall_missing_ports_covers_all_ports() -> None:
    """REQ-0022-02"""
    api = api_with_projects("p1").set(
        "list_firewalls",
        "p1",
        value=[
            {
                "name": "all-ports",
                "sourceRanges": ["::/0"],
                "allowed": [{"IPProtocol": "6"}],
            },
            {
                "name": "empty-ports-list",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": 6, "ports": []}],
            },
        ],
    )

    findings = run_check(NoNumericTcpSshRdpFromInternet, make_env(api))

    assert {finding.resource.rsplit("/", 1)[-1] for finding in findings} == {
        "all-ports",
        "empty-ports-list",
    }
    assert all(finding.status is Status.FAIL for finding in findings)
    assert all(finding.evidence["exposed_ports"] == [22, 3389] for finding in findings)


def test_numeric_protocol_firewall_uninterpretable_ports_warn() -> None:
    """REQ-0022-02"""
    api = api_with_projects("p1").set(
        "list_firewalls",
        "p1",
        value=[
            {
                "name": "unknown-port",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "6", "ports": ["ssh"]}],
            }
        ],
    )

    findings = run_check(NoNumericTcpSshRdpFromInternet, make_env(api))

    assert [(finding.status, finding.resource.rsplit("/", 1)[-1]) for finding in findings] == [
        (Status.WARN, "unknown-port")
    ]


def test_numeric_protocol_firewall_uninterpretable_source_range_warns() -> None:
    """REQ-0022-02"""
    api = api_with_projects("p1").set(
        "list_firewalls",
        "p1",
        value=[
            {
                "name": "unknown-source",
                "sourceRanges": ["not-a-cidr"],
                "allowed": [{"IPProtocol": "6", "ports": ["22"]}],
            }
        ],
    )

    findings = run_check(NoNumericTcpSshRdpFromInternet, make_env(api))

    assert [(finding.status, finding.resource.rsplit("/", 1)[-1]) for finding in findings] == [
        (Status.WARN, "unknown-source")
    ]


def test_dns_logging_matches_full_project_scoped_network_identity() -> None:
    """REQ-0022-08"""
    network_url = f"{COMPUTE}/global/networks/shared"
    api = api_with_projects("p1").set(
        "list_networks",
        "p1",
        value=[{"name": "shared", "selfLink": network_url}],
    )
    api.set(
        "list_dns_policies",
        "p1",
        value=[
            {
                "name": "wrong-project",
                "enableLogging": True,
                "networks": [
                    {"networkUrl": "projects/other/global/networks/shared"},
                ],
            }
        ],
    )

    assert statuses(run_check(DnsLoggingProjectScoped, make_env(api))) == [Status.FAIL]

    api.set(
        "list_dns_policies",
        "p1",
        value=[
            {
                "name": "matching-disabled",
                "enableLogging": False,
                "networks": [{"networkUrl": network_url}],
            }
        ],
    )
    assert statuses(run_check(DnsLoggingProjectScoped, make_env(api))) == [Status.FAIL]

    api.set(
        "list_dns_policies",
        "p1",
        value=[
            {
                "name": "matching",
                "enableLogging": True,
                "networks": [{"networkUrl": network_url}],
            }
        ],
    )
    assert statuses(run_check(DnsLoggingProjectScoped, make_env(api))) == [Status.PASS]


def test_dns_logging_skips_network_without_canonical_identity() -> None:
    """REQ-0022-08"""
    api = api_with_projects("p1").set(
        "list_networks",
        "p1",
        value=[{"name": "shared"}],
    )

    findings = run_check(DnsLoggingProjectScoped, make_env(api))

    assert findings[0].status is Status.SKIPPED
