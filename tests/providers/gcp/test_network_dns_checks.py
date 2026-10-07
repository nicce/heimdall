"""PASS/FAIL tests for network and DNS checks."""

from __future__ import annotations

import pytest

from secassess.core import Status
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.checks.dns import DnssecEnabled, DnssecNoRsaSha1
from secassess.providers.gcp.checks.network import (
    DnsLogging,
    LbLoggingEnabled,
    NoDefaultNetwork,
    NoLegacyNetworks,
    NoRdpFromInternet,
    NoSshFromInternet,
    SslPolicyStrong,
    SubnetFlowLogs,
    exposes_tcp_port,
    ssl_policy_problem,
)
from tests.providers.gcp.fake import FakeGcpApi, api_with_projects, make_env, run_check, statuses

NET_URL = "https://www.googleapis.com/compute/v1/projects/p1/global/networks"


def _networks(*networks: Json) -> FakeGcpApi:
    return api_with_projects("p1").set("list_networks", "p1", value=list(networks))


def _net(name: str, **extra: object) -> Json:
    return {"name": name, "selfLink": f"{NET_URL}/{name}", **extra}


def test_dns_logging() -> None:
    """REQ-0003-30"""
    api = _networks(_net("logged"), _net("unlogged"), _net("off"))
    api.set(
        "list_dns_policies",
        "p1",
        value=[
            {"enableLogging": True, "networks": [{"networkUrl": f"{NET_URL}/logged"}]},
            {"enableLogging": False, "networks": [{"networkUrl": f"{NET_URL}/off"}]},
        ],
    )
    findings = {f.resource: f.status for f in run_check(DnsLogging, make_env(api))}
    assert findings == {
        "projects/p1/global/networks/logged": Status.PASS,
        "projects/p1/global/networks/unlogged": Status.FAIL,
        "projects/p1/global/networks/off": Status.FAIL,
    }
    assert statuses(run_check(DnsLogging, make_env(_networks()))) == [Status.PASS]


def test_default_network() -> None:
    """REQ-0003-30"""
    assert statuses(run_check(NoDefaultNetwork, make_env(_networks(_net("default"))))) == [
        Status.FAIL
    ]
    assert statuses(run_check(NoDefaultNetwork, make_env(_networks(_net("prod"))))) == [Status.PASS]


def test_legacy_networks() -> None:
    """REQ-0003-30"""
    api = _networks(_net("legacy", IPv4Range="10.0.0.0/16"), _net("vpc"))
    findings = {
        f.resource.rsplit("/", 1)[1]: f.status for f in run_check(NoLegacyNetworks, make_env(api))
    }
    assert findings == {"legacy": Status.FAIL, "vpc": Status.PASS}
    assert statuses(run_check(NoLegacyNetworks, make_env(_networks()))) == [Status.PASS]


def _rule(**overrides: object) -> Json:
    return {
        "name": "r",
        "direction": "INGRESS",
        "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
        **overrides,
    }


@pytest.mark.parametrize(
    ("rule", "exposed"),
    [
        (_rule(), True),
        (_rule(sourceRanges=["::/0"]), True),
        (_rule(allowed=[{"IPProtocol": "6", "ports": ["20-30"]}]), True),
        (_rule(allowed=[{"IPProtocol": "all"}]), True),
        (_rule(allowed=[{"IPProtocol": "tcp"}]), True),
        (_rule(allowed=[{"IPProtocol": "udp", "ports": ["22"]}]), False),
        (_rule(allowed=[{"IPProtocol": "tcp", "ports": ["23-3388"]}]), False),
        (_rule(allowed=[{"IPProtocol": "tcp", "ports": ["bad"]}]), False),
        (_rule(sourceRanges=["35.235.240.0/20"]), False),
        (_rule(disabled=True), False),
        (_rule(direction="EGRESS"), False),
        (_rule(allowed=[], denied=[{"IPProtocol": "all"}]), False),
        (
            {"name": "minimal", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]},
            True,
        ),
    ],
)
def test_firewall_matching(rule: Json, exposed: bool) -> None:
    """REQ-0003-32"""
    assert exposes_tcp_port(rule, 22) is exposed


def test_ssh_and_rdp_checks() -> None:
    """REQ-0003-30"""
    api = api_with_projects("p1").set(
        "list_firewalls",
        "p1",
        value=[
            _rule(name="ssh", network=f"{NET_URL}/prod"),
            _rule(name="rdp", allowed=[{"IPProtocol": "tcp", "ports": ["3389"]}]),
        ],
    )
    ssh = run_check(NoSshFromInternet, make_env(api))
    assert [(f.resource, f.status) for f in ssh] == [
        ("projects/p1/global/firewalls/ssh", Status.FAIL)
    ]
    assert ssh[0].evidence["network"] == "prod"
    rdp = run_check(NoRdpFromInternet, make_env(api))
    assert [(f.resource, f.status) for f in rdp] == [
        ("projects/p1/global/firewalls/rdp", Status.FAIL)
    ]
    clean = api_with_projects("p1").set("list_firewalls", "p1", value=[_rule(disabled=True)])
    assert statuses(run_check(NoSshFromInternet, make_env(clean))) == [Status.PASS]
    assert statuses(run_check(NoRdpFromInternet, make_env(clean))) == [Status.PASS]


def _subnet(name: str, **extra: object) -> Json:
    return {"name": name, "region": "https://x/regions/europe-north1", **extra}


def test_subnet_flow_logs() -> None:
    """REQ-0003-30"""
    full = {
        "enable": True,
        "aggregationInterval": "INTERVAL_5_SEC",
        "flowSampling": 1.0,
        "metadata": "INCLUDE_ALL_METADATA",
    }
    api = api_with_projects("p1").set(
        "list_subnetworks",
        "p1",
        value=[
            _subnet("off"),
            _subnet("legacy-on", enableFlowLogs=True, logConfig={"flowSampling": 1}),
            _subnet(
                "partial",
                purpose="PRIVATE",
                logConfig={
                    **full,
                    "flowSampling": 0.5,
                    "aggregationInterval": "INTERVAL_1_MIN",
                    "metadata": "EXCLUDE_ALL_METADATA",
                },
            ),
            _subnet("full", purpose="PRIVATE", logConfig=full),
            _subnet("filtered", purpose="PRIVATE", logConfig={**full, "filterExpr": "true"}),
            _subnet("proxy", purpose="REGIONAL_MANAGED_PROXY"),
        ],
    )
    findings = {f.resource.rsplit("/", 1)[1]: f for f in run_check(SubnetFlowLogs, make_env(api))}
    assert {k: f.status for k, f in findings.items()} == {
        "off": Status.FAIL,
        "legacy-on": Status.PASS,
        "partial": Status.WARN,
        "full": Status.PASS,
        "filtered": Status.WARN,
    }
    assert "filterExpr set" in findings["filtered"].message
    assert findings["off"].resource == "projects/p1/regions/europe-north1/subnetworks/off"
    for gap in ("flowSampling=0.5", "INTERVAL_1_MIN", "EXCLUDE_ALL_METADATA"):
        assert gap in findings["partial"].message
    proxy_only = api_with_projects("p1").set(
        "list_subnetworks", "p1", value=[_subnet("proxy", purpose="REGIONAL_MANAGED_PROXY")]
    )
    assert statuses(run_check(SubnetFlowLogs, make_env(proxy_only))) == [Status.PASS]


def _zones(*zones: Json) -> FakeGcpApi:
    return api_with_projects("p1").set("list_managed_zones", "p1", value=list(zones))


def _zone(name: str, state: str = "on", algorithm: str = "rsasha256", **extra: object) -> Json:
    return {
        "name": name,
        "visibility": "public",
        "dnssecConfig": {
            "state": state,
            "defaultKeySpecs": [
                {"keyType": "keySigning", "algorithm": algorithm},
                {"keyType": "zoneSigning", "algorithm": "ecdsap256sha256"},
            ],
        },
        **extra,
    }


def test_dnssec_enabled() -> None:
    """REQ-0003-30"""
    api = _zones(
        _zone("on"), _zone("off", state="off"), _zone("private", state="off", visibility="private")
    )
    findings = {f.resource: f.status for f in run_check(DnssecEnabled, make_env(api))}
    assert findings == {
        "projects/p1/managedZones/on": Status.PASS,
        "projects/p1/managedZones/off": Status.FAIL,
    }
    assert statuses(run_check(DnssecEnabled, make_env(_zones()))) == [Status.PASS]


def test_dnssec_no_rsasha1() -> None:
    """REQ-0003-30"""
    api = _zones(
        _zone("weak", algorithm="RSASHA1"),
        _zone("strong"),
        _zone("off", state="off", algorithm="rsasha1"),
    )
    findings = run_check(DnssecNoRsaSha1, make_env(api))
    assert {f.resource: f.status for f in findings} == {
        "projects/p1/managedZones/weak": Status.FAIL,
        "projects/p1/managedZones/strong": Status.PASS,
    }
    weak = next(f for f in findings if f.status is Status.FAIL)
    assert weak.evidence["key_types"] == ["keySigning"]
    assert statuses(run_check(DnssecNoRsaSha1, make_env(_zones(_zone("off", state="off"))))) == [
        Status.PASS
    ]


COMPUTE = "https://www.googleapis.com/compute/v1/projects/p1"


def test_lb_logging() -> None:
    """REQ-0004-24"""
    api = api_with_projects("p1").set(
        "list_backend_services",
        "p1",
        value=[
            {
                "selfLink": f"{COMPUTE}/global/backendServices/on",
                "protocol": "HTTPS",
                "logConfig": {"enable": True},
            },
            {"selfLink": f"{COMPUTE}/global/backendServices/off", "protocol": "HTTP2"},
            {"selfLink": f"{COMPUTE}/regions/r/backendServices/default-protocol"},
            {"selfLink": f"{COMPUTE}/global/backendServices/tcp", "protocol": "TCP"},
        ],
    )
    findings = {f.resource: f.status for f in run_check(LbLoggingEnabled, make_env(api))}
    assert findings == {
        "projects/p1/global/backendServices/on": Status.PASS,
        "projects/p1/global/backendServices/off": Status.FAIL,
        "projects/p1/regions/r/backendServices/default-protocol": Status.FAIL,
    }
    assert statuses(run_check(LbLoggingEnabled, make_env(api_with_projects("p1")))) == [Status.PASS]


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
