"""Tests for the discovery-based GCP API wrapper (no network)."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httplib2
import pytest
from googleapiclient.errors import HttpError

from secassess.providers.gcp import discovery
from secassess.providers.gcp.discovery import DiscoveryGcpApi, map_http_error
from secassess.providers.gcp.errors import (
    ApiDisabledError,
    GcpApiError,
    NotFoundError,
    PermissionDeniedError,
)

Call = tuple[str, str, tuple[str, ...], dict[str, Any]]
Handler = Callable[[Call], Any]


class FakeRequest:
    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome

    def execute(self, num_retries: int = 0) -> Any:
        if isinstance(outcome := self.outcome, Exception):
            raise outcome
        return outcome


class FakeNode:
    def __init__(self, api: str, version: str, path: tuple[str, ...], fake: FakeFactory) -> None:
        self._api, self._version, self._path, self._fake = api, version, path, fake

    def __getattr__(self, name: str) -> Callable[..., Any]:
        def call(**kwargs: Any) -> Any:
            path = (*self._path, name)
            if not kwargs:
                return FakeNode(self._api, self._version, path, self._fake)
            record: Call = (self._api, self._version, path, kwargs)
            self._fake.calls.append(record)
            return FakeRequest(self._fake.handler(record))

        return call


class FakeFactory:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.calls: list[Call] = []
        self.built: list[tuple[str, str]] = []

    def __call__(self, api: str, version: str) -> FakeNode:
        self.built.append((api, version))
        return FakeNode(api, version, (), self)


def http_error(
    status: int, body: object = None, headers: dict[str, str] | None = None
) -> HttpError:
    resp = httplib2.Response({"status": status, **(headers or {})})
    content = json.dumps(body).encode() if body is not None else b"not json"
    return HttpError(resp=resp, content=content)


def test_non_read_methods_are_refused_before_any_request() -> None:
    """REQ-0003-11"""
    factory = FakeFactory(lambda call: {})
    api = DiscoveryGcpApi(factory)
    for method in ("delete", "insert", "patch", "setIamPolicy", "update"):
        with pytest.raises(ValueError, match="non-read"):
            api._request("compute", "v1", ("instances",), method, {})
    assert factory.calls == []
    assert {
        "get",
        "list",
        "aggregatedList",
        "getIamPolicy",
        "getEffectivePolicy",
    } == discovery.READ_METHODS


def test_list_follows_next_page_token() -> None:
    """REQ-0003-12"""

    def handler(call: Call) -> Any:
        if call[3].get("pageToken") == "t2":
            return {"items": [{"name": "c"}]}
        return {"items": [{"name": "a"}, {"name": "b"}], "nextPageToken": "t2"}

    factory = FakeFactory(handler)
    networks = DiscoveryGcpApi(factory).list_networks("p1")
    assert [n["name"] for n in networks] == ["a", "b", "c"]
    assert [c[3] for c in factory.calls] == [
        {"project": "p1"},
        {"project": "p1", "pageToken": "t2"},
    ]


def test_aggregated_list_is_flattened() -> None:
    """REQ-0003-12"""

    def handler(call: Call) -> Any:
        assert call[2] == ("subnetworks", "aggregatedList")
        return {
            "items": {
                "regions/a": {"subnetworks": [{"name": "s1"}]},
                "regions/b": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
                "regions/c": {"subnetworks": [{"name": "s2"}, {"name": "s3"}]},
            }
        }

    subnets = DiscoveryGcpApi(FakeFactory(handler)).list_subnetworks("p1")
    assert [s["name"] for s in subnets] == ["s1", "s2", "s3"]


def test_identical_calls_are_cached_including_errors() -> None:
    """REQ-0003-14"""

    def handler(call: Call) -> Any:
        if call[3].get("name") == "projects/missing":
            return http_error(404, {"error": {"message": "not found"}})
        return {"projectId": "p1"}

    factory = FakeFactory(handler)
    api = DiscoveryGcpApi(factory)
    assert api.get_project("p1") == api.get_project("p1")
    assert api.list_networks("p1") == api.list_networks("p1")
    for _ in range(2):
        with pytest.raises(NotFoundError):
            api.get_project("missing")
    assert len(factory.calls) == 3
    assert factory.built == [("cloudresourcemanager", "v3"), ("compute", "v1")]


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (
            403,
            {"error": {"message": "x", "details": [{"reason": "SERVICE_DISABLED"}]}},
            ApiDisabledError,
        ),
        (
            403,
            {"error": {"message": "API has not been used in project 1 before", "errors": []}},
            ApiDisabledError,
        ),
        (
            403,
            {"error": {"message": "x", "errors": [{"reason": "accessNotConfigured"}]}},
            ApiDisabledError,
        ),
        (403, {"error": {"message": "Permission denied"}}, PermissionDeniedError),
        (404, {"error": {"message": "Not found"}}, NotFoundError),
        (500, {"error": {"message": "Backend error"}}, GcpApiError),
        (429, None, GcpApiError),
        (400, {"error": "bad"}, GcpApiError),
    ],
)
def test_http_errors_are_mapped(status: int, body: object, expected: type[GcpApiError]) -> None:
    """REQ-0003-13"""
    error = map_http_error(http_error(status, body))
    assert type(error) is expected
    assert str(error).startswith(f"HTTP {status}")


def test_mapped_errors_do_not_leak_request_details() -> None:
    """REQ-0003-13"""
    exc = http_error(
        403, {"error": {"message": "Permission denied"}}, {"authorization": "Bearer SECRET"}
    )
    exc.uri = "https://example.test/v1/x?access_token=SECRET"
    api = DiscoveryGcpApi(FakeFactory(lambda call: exc))
    with pytest.raises(PermissionDeniedError) as info:
        api.get_folder("folders/1")
    assert "SECRET" not in str(info.value)
    assert info.value.__cause__ is None


def test_api_methods_build_expected_requests() -> None:
    """REQ-0003-10"""

    def handler(call: Call) -> Any:
        path = call[2]
        if path[-2:] == ("locations", "list"):
            return {"locations": [{"locationId": "europe-north1"}]}
        if path[-2:] == ("keyRings", "list"):
            return {"keyRings": [{"name": "projects/p1/locations/europe-north1/keyRings/r"}]}
        if path[-2:] == ("cryptoKeys", "list"):
            return {"cryptoKeys": [{"name": f"{call[3]['parent']}/cryptoKeys/k"}]}
        if path[-2:] == ("keys", "list") and call[0] == "iam":
            return {"keys": [{"name": "k1"}]}
        return {}

    factory = FakeFactory(handler)
    api = DiscoveryGcpApi(factory)
    api.get_iam_policy("folders/5")
    api.list_folders("organizations/9")
    api.list_projects("folders/5")
    api.list_service_accounts("p1")
    assert api.list_user_managed_keys("sa@p1.iam.gserviceaccount.com") == [{"name": "k1"}]
    keys = api.list_crypto_keys("p1")
    api.get_crypto_key_iam_policy(keys[0]["name"])
    api.list_api_keys("p1")
    api.list_essential_contacts("organizations/9")
    api.get_effective_org_policy("organizations/9", "constraints/compute.requireOsLogin")
    api.list_sinks("folders/5")
    api.get_log_bucket("projects/p1/locations/global/buckets/b")
    api.get_storage_bucket("b")
    api.get_service("p1", "cloudasset.googleapis.com")
    api.list_firewalls("p1")
    api.list_managed_zones("p1")
    api.list_dns_policies("p1")

    recorded = {(c[0], ".".join(c[2])): c[3] for c in factory.calls}
    assert recorded[("cloudresourcemanager", "folders.getIamPolicy")] == {
        "resource": "folders/5",
        "body": {"options": {"requestedPolicyVersion": 3}},
    }
    assert recorded[("iam", "projects.serviceAccounts.keys.list")] == {
        "name": "projects/-/serviceAccounts/sa@p1.iam.gserviceaccount.com",
        "keyTypes": "USER_MANAGED",
    }
    assert keys == [{"name": "projects/p1/locations/europe-north1/keyRings/r/cryptoKeys/k"}]
    assert recorded[("cloudkms", "projects.locations.keyRings.cryptoKeys.getIamPolicy")] == {
        "resource": keys[0]["name"],
        "options_requestedPolicyVersion": 3,
    }
    assert recorded[("apikeys", "projects.locations.keys.list")] == {
        "parent": "projects/p1/locations/global"
    }
    assert recorded[("orgpolicy", "organizations.policies.getEffectivePolicy")] == {
        "name": "organizations/9/policies/compute.requireOsLogin"
    }
    assert recorded[("essentialcontacts", "organizations.contacts.list")] == {
        "parent": "organizations/9"
    }
    assert recorded[("logging", "folders.sinks.list")] == {"parent": "folders/5"}
    assert recorded[("logging", "projects.locations.buckets.get")] == {
        "name": "projects/p1/locations/global/buckets/b"
    }
    assert recorded[("serviceusage", "services.get")] == {
        "name": "projects/p1/services/cloudasset.googleapis.com"
    }


def test_resource_api_methods_build_expected_requests() -> None:
    """REQ-0004-10"""

    def handler(call: Call) -> Any:
        if call[2] == ("instances", "aggregatedList"):
            return {"items": {"zones/a": {"instances": [{"name": "vm"}]}}}
        return {}

    factory = FakeFactory(handler)
    api = DiscoveryGcpApi(factory)
    assert api.list_instances("p1") == [{"name": "vm"}]
    api.list_log_metrics("p1")
    api.list_alert_policies("p1")
    api.get_compute_project("p1")
    api.list_backend_services("p1")
    api.list_target_https_proxies("p1")
    api.list_target_ssl_proxies("p1")
    api.list_ssl_policies("p1")
    api.list_regions("p1")
    api.list_buckets("p1")
    api.get_bucket_iam_policy("b")
    api.list_sql_instances("p1")
    api.list_datasets("p1")
    api.get_dataset("p1", "d")
    api.list_tables("p1", "d")
    api.get_table("p1", "d", "t")
    api.list_dataproc_clusters("p1", "europe-north1")
    api.list_gke_clusters("p1")
    api.list_gke_node_pools("p1", "europe-north1", "cluster-1")

    recorded = {(c[0], c[1], ".".join(c[2])): c[3] for c in factory.calls}
    assert recorded == {
        ("compute", "v1", "instances.aggregatedList"): {"project": "p1"},
        ("logging", "v2", "projects.metrics.list"): {"parent": "projects/p1"},
        ("monitoring", "v3", "projects.alertPolicies.list"): {"name": "projects/p1"},
        ("compute", "v1", "projects.get"): {"project": "p1"},
        ("compute", "v1", "backendServices.aggregatedList"): {"project": "p1"},
        ("compute", "v1", "targetHttpsProxies.aggregatedList"): {"project": "p1"},
        ("compute", "v1", "targetSslProxies.list"): {"project": "p1"},
        ("compute", "v1", "sslPolicies.aggregatedList"): {"project": "p1"},
        ("compute", "v1", "regions.list"): {"project": "p1"},
        ("storage", "v1", "buckets.list"): {"project": "p1"},
        ("storage", "v1", "buckets.getIamPolicy"): {
            "bucket": "b",
            "optionsRequestedPolicyVersion": 3,
        },
        ("sqladmin", "v1", "instances.list"): {"project": "p1"},
        ("bigquery", "v2", "datasets.list"): {"projectId": "p1"},
        ("bigquery", "v2", "datasets.get"): {"projectId": "p1", "datasetId": "d"},
        ("bigquery", "v2", "tables.list"): {"projectId": "p1", "datasetId": "d"},
        ("bigquery", "v2", "tables.get"): {"projectId": "p1", "datasetId": "d", "tableId": "t"},
        ("dataproc", "v1", "projects.regions.clusters.list"): {
            "projectId": "p1",
            "region": "europe-north1",
        },
        ("container", "v1", "projects.locations.clusters.list"): {
            "parent": "projects/p1/locations/-"
        },
        ("container", "v1", "projects.locations.clusters.nodePools.list"): {
            "parent": "projects/p1/locations/europe-north1/clusters/cluster-1"
        },
    }


def test_create_discovery_api_uses_adc_and_quota_project(monkeypatch: pytest.MonkeyPatch) -> None:
    """REQ-0003-44"""
    import google.auth  # noqa: PLC0415 - patched in this test
    from googleapiclient import discovery as gdiscovery  # noqa: PLC0415 - patched in this test

    class Creds:
        quota: str | None = None

        def with_quota_project(self, quota: str) -> Creds:
            updated = Creds()
            updated.quota = quota
            return updated

    scopes_seen: list[object] = []

    def fake_default(scopes: object = None) -> tuple[Creds, str]:
        scopes_seen.append(scopes)
        return Creds(), "adc-project"

    built: list[dict[str, Any]] = []

    def fake_build(api: str, version: str, **kwargs: Any) -> object:
        built.append({"api": api, "version": version, **kwargs})
        return FakeNode(api, version, (), FakeFactory(lambda call: {"ok": True}))

    monkeypatch.setattr(google.auth, "default", fake_default)
    monkeypatch.setattr(gdiscovery, "build", fake_build)

    api = discovery.create_discovery_api("billing-project")
    assert api.get_storage_bucket("b") == {"ok": True}
    assert scopes_seen == [["https://www.googleapis.com/auth/cloud-platform"]]
    assert built[0]["credentials"].quota == "billing-project"
    assert built[0]["cache_discovery"] is False
    assert built[0]["static_discovery"] is True
