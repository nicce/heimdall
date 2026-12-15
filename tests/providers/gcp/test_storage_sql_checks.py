"""Tests for Cloud SQL (CIS GCP §6) checks."""

from __future__ import annotations

from typing import Any

from heimdall.core import Check, Status, default_registry
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.sql import DeletionProtection, NoIpv6WideAuthorizedNetworks
from tests.providers.gcp.fake import FakeGcpApi, api_with_projects, make_env, run_check


def _results(check: type[Check], api: FakeGcpApi) -> dict[str, Status]:
    return {f.resource.rsplit("/", 1)[-1]: f.status for f in run_check(check, make_env(api))}


def _sql(name: str = "db", version: str = "POSTGRES_15", **settings: Any) -> Json:
    extra = settings.pop("instance", {})
    return {"name": name, "databaseVersion": version, "settings": settings, **extra}


def _instances(*instances: Json) -> FakeGcpApi:
    return api_with_projects("p1").set("list_sql_instances", "p1", value=list(instances))


def test_sql_retirement_leaves_deletion_protection() -> None:
    """REQ-0019-02/03, REQ-0022-01: retain new narrow coverage under a new ID."""
    ids = {check.metadata.id for check in default_registry.select(providers=["gcp"])}
    assert {check_id for check_id in ids if check_id.startswith("gcp.sql.")} == {
        "gcp.sql.deletion_protection",
        "gcp.sql.no_ipv6_wide_authorized_networks",
    }


def test_deletion_protection() -> None:
    """REQ-0004-24"""
    api = _instances(_sql("on", deletionProtectionEnabled=True), _sql("off"))
    assert _results(DeletionProtection, api) == {"on": Status.PASS, "off": Status.FAIL}
    assert _results(DeletionProtection, _instances()) == {"p1": Status.PASS}


def test_ipv6_wide_authorized_networks_fail() -> None:
    """REQ-0022-03"""
    api = _instances(
        _sql(
            "open",
            ipConfiguration={"authorizedNetworks": [{"value": "::/0"}]},
        ),
        _sql(
            "open-expanded",
            ipConfiguration={
                "authorizedNetworks": [{"value": "0:0:0:0:0:0:0:0/0"}],
            },
        ),
        _sql(
            "restricted",
            ipConfiguration={"authorizedNetworks": [{"value": "2001:db8::/32"}]},
        ),
    )

    assert _results(NoIpv6WideAuthorizedNetworks, api) == {
        "open": Status.FAIL,
        "open-expanded": Status.FAIL,
        "restricted": Status.PASS,
    }
    assert _results(NoIpv6WideAuthorizedNetworks, _instances()) == {"p1": Status.PASS}


def test_missing_or_malformed_authorized_network_data_is_not_a_pass() -> None:
    """REQ-0022-03"""
    api = _instances(
        _sql("missing"),
        _sql("empty", ipConfiguration={}),
        _sql("malformed", ipConfiguration={"authorizedNetworks": [{"value": "not-a-cidr"}]}),
    )

    assert _results(NoIpv6WideAuthorizedNetworks, api) == {
        "missing": Status.SKIPPED,
        "empty": Status.PASS,
        "malformed": Status.WARN,
    }
