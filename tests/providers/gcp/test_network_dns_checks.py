"""PASS/FAIL tests for network and DNS checks."""

from __future__ import annotations

import pytest

from heimdall.core import Status
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.network import (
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
