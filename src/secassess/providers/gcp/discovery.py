"""``GcpApi`` implementation backed by google-api-python-client discovery clients."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from googleapiclient.errors import HttpError

from secassess.providers.gcp.api import Json
from secassess.providers.gcp.errors import (
    ApiDisabledError,
    GcpApiError,
    NotFoundError,
    PermissionDeniedError,
)

ServiceFactory = Callable[[str, str], Any]

READ_METHODS = frozenset({"get", "list", "aggregatedList", "getIamPolicy", "getEffectivePolicy"})

_DISABLED_REASONS = frozenset({"SERVICE_DISABLED", "accessNotConfigured"})
_DISABLED_PHRASES = ("has not been used in project", "is disabled")
_HTTP_FORBIDDEN = 403
_HTTP_NOT_FOUND = 404


def map_http_error(exc: HttpError) -> GcpApiError:
    """Translate an ``HttpError`` into a ``GcpApiError`` without leaking request details."""
    status = int(getattr(exc.resp, "status", 0) or 0)
    message, reasons = _parse_error_body(exc.content)
    text = f"HTTP {status}: {message}" if message else f"HTTP {status}"
    if status == _HTTP_FORBIDDEN:
        if reasons & _DISABLED_REASONS or any(p in message for p in _DISABLED_PHRASES):
            return ApiDisabledError(text)
        return PermissionDeniedError(text)
    if status == _HTTP_NOT_FOUND:
        return NotFoundError(text)
    return GcpApiError(text)


def _parse_error_body(content: bytes | str | None) -> tuple[str, set[str]]:
    if not content:
        return "", set()
    try:
        body = json.loads(content)
    except (ValueError, TypeError):
        return "", set()
    error = body.get("error", {}) if isinstance(body, dict) else {}
    if not isinstance(error, dict):
        return str(error), set()
    reasons = {str(e.get("reason")) for e in error.get("errors", []) if isinstance(e, dict)}
    reasons |= {str(d.get("reason")) for d in error.get("details", []) if isinstance(d, dict)}
    return str(error.get("message", "")), reasons


def _collection(resource: str) -> str:
    return resource.split("/", 1)[0]


class DiscoveryGcpApi:
    """Read-only, caching GCP API client. See ``GcpApi`` for the method contract."""

    def __init__(self, service_factory: ServiceFactory) -> None:
        self._factory = service_factory
        self._services: dict[tuple[str, str], Any] = {}
        self._cache: dict[str, Any] = {}

    # -- plumbing ---------------------------------------------------------

    def _service(self, api: str, version: str) -> Any:
        key = (api, version)
        if key not in self._services:
            self._services[key] = self._factory(api, version)
        return self._services[key]

    def _request(
        self, api: str, version: str, path: tuple[str, ...], method: str, kwargs: dict[str, Any]
    ) -> Any:
        if method not in READ_METHODS:
            raise ValueError(f"Refusing to call non-read method {method!r}")
        target = self._service(api, version)
        for part in path:
            target = getattr(target, part)()
        return getattr(target, method)(**kwargs)

    def _cached(self, key: str, compute: Callable[[], Any]) -> Any:
        if key in self._cache:
            cached = self._cache[key]
            if isinstance(cached, GcpApiError):
                raise cached
            return cached
        try:
            value = compute()
        except GcpApiError as exc:
            self._cache[key] = exc
            raise
        self._cache[key] = value
        return value

    @staticmethod
    def _execute(request: Any) -> Json:
        try:
            response = request.execute(num_retries=3)
        except HttpError as exc:
            raise map_http_error(exc) from None
        return response if isinstance(response, dict) else {}

    def _call(
        self, api: str, version: str, path: tuple[str, ...], method: str, **kwargs: Any
    ) -> Json:
        key = json.dumps([api, version, path, method, kwargs], sort_keys=True, default=str)
        result: Json = self._cached(
            key, lambda: self._execute(self._request(api, version, path, method, kwargs))
        )
        return result

    def _list(
        self,
        api: str,
        version: str,
        path: tuple[str, ...],
        items_key: str,
        method: str = "list",
        **kwargs: Any,
    ) -> list[Json]:
        key = json.dumps(["list", api, version, path, method, kwargs], sort_keys=True, default=str)

        def fetch() -> list[Json]:
            items: list[Json] = []
            page_token: str | None = None
            while True:
                params = dict(kwargs)
                if page_token:
                    params["pageToken"] = page_token
                response = self._execute(self._request(api, version, path, method, params))
                raw = response.get(items_key, [])
                if method == "aggregatedList" and isinstance(raw, dict):
                    for scoped in raw.values():
                        items.extend(scoped.get(items_key_for_aggregated(path), []))
                else:
                    items.extend(raw)
                page_token = response.get("nextPageToken")
                if not page_token:
                    return items

        result: list[Json] = self._cached(key, fetch)
        return result

    # -- Resource Manager -------------------------------------------------

    def get_project(self, project_id: str) -> Json:
        return self._call(
            "cloudresourcemanager", "v3", ("projects",), "get", name=f"projects/{project_id}"
        )

    def get_folder(self, folder: str) -> Json:
        return self._call("cloudresourcemanager", "v3", ("folders",), "get", name=folder)

    def list_folders(self, parent: str) -> list[Json]:
        return self._list("cloudresourcemanager", "v3", ("folders",), "folders", parent=parent)

    def list_projects(self, parent: str) -> list[Json]:
        return self._list("cloudresourcemanager", "v3", ("projects",), "projects", parent=parent)

    def get_iam_policy(self, resource: str) -> Json:
        return self._call(
            "cloudresourcemanager",
            "v3",
            (_collection(resource),),
            "getIamPolicy",
            resource=resource,
            body={"options": {"requestedPolicyVersion": 3}},
        )

    # -- IAM --------------------------------------------------------------

    def list_service_accounts(self, project_id: str) -> list[Json]:
        return self._list(
            "iam", "v1", ("projects", "serviceAccounts"), "accounts", name=f"projects/{project_id}"
        )

    def list_user_managed_keys(self, service_account: str) -> list[Json]:
        response = self._call(
            "iam",
            "v1",
            ("projects", "serviceAccounts", "keys"),
            "list",
            name=f"projects/-/serviceAccounts/{service_account}",
            keyTypes="USER_MANAGED",
        )
        return list(response.get("keys", []))

    # -- Cloud KMS --------------------------------------------------------

    def list_crypto_keys(self, project_id: str) -> list[Json]:
        keys: list[Json] = []
        locations = self._list(
            "cloudkms", "v1", ("projects", "locations"), "locations", name=f"projects/{project_id}"
        )
        for location in locations:
            key_rings = self._list(
                "cloudkms",
                "v1",
                ("projects", "locations", "keyRings"),
                "keyRings",
                parent=f"projects/{project_id}/locations/{location['locationId']}",
            )
            for ring in key_rings:
                keys.extend(
                    self._list(
                        "cloudkms",
                        "v1",
                        ("projects", "locations", "keyRings", "cryptoKeys"),
                        "cryptoKeys",
                        parent=ring["name"],
                    )
                )
        return keys

    def get_crypto_key_iam_policy(self, crypto_key: str) -> Json:
        return self._call(
            "cloudkms",
            "v1",
            ("projects", "locations", "keyRings", "cryptoKeys"),
            "getIamPolicy",
            resource=crypto_key,
            options_requestedPolicyVersion=3,
        )

    # -- API Keys ---------------------------------------------------------

    def list_api_keys(self, project_id: str) -> list[Json]:
        return self._list(
            "apikeys",
            "v2",
            ("projects", "locations", "keys"),
            "keys",
            parent=f"projects/{project_id}/locations/global",
        )

    # -- Essential Contacts / Org Policy ----------------------------------

    def list_essential_contacts(self, resource: str) -> list[Json]:
        return self._list(
            "essentialcontacts",
            "v1",
            (_collection(resource), "contacts"),
            "contacts",
            parent=resource,
        )

    def get_effective_org_policy(self, resource: str, constraint: str) -> Json:
        name = constraint.removeprefix("constraints/")
        return self._call(
            "orgpolicy",
            "v2",
            (_collection(resource), "policies"),
            "getEffectivePolicy",
            name=f"{resource}/policies/{name}",
        )

    # -- Logging / Storage / Service Usage --------------------------------

    def list_sinks(self, resource: str) -> list[Json]:
        return self._list(
            "logging", "v2", (_collection(resource), "sinks"), "sinks", parent=resource
        )

    def get_log_bucket(self, name: str) -> Json:
        return self._call(
            "logging", "v2", (_collection(name), "locations", "buckets"), "get", name=name
        )

    def get_storage_bucket(self, bucket: str) -> Json:
        return self._call("storage", "v1", ("buckets",), "get", bucket=bucket)

    def get_service(self, project_id: str, service: str) -> Json:
        return self._call(
            "serviceusage",
            "v1",
            ("services",),
            "get",
            name=f"projects/{project_id}/services/{service}",
        )

    # -- Compute / DNS ----------------------------------------------------

    def list_networks(self, project_id: str) -> list[Json]:
        return self._list("compute", "v1", ("networks",), "items", project=project_id)

    def list_subnetworks(self, project_id: str) -> list[Json]:
        return self._list(
            "compute", "v1", ("subnetworks",), "items", method="aggregatedList", project=project_id
        )

    def list_firewalls(self, project_id: str) -> list[Json]:
        return self._list("compute", "v1", ("firewalls",), "items", project=project_id)

    def list_managed_zones(self, project_id: str) -> list[Json]:
        return self._list("dns", "v1", ("managedZones",), "managedZones", project=project_id)

    def list_dns_policies(self, project_id: str) -> list[Json]:
        return self._list("dns", "v1", ("policies",), "policies", project=project_id)

    # -- Logging metrics / Cloud Monitoring -------------------------------

    def list_log_metrics(self, project_id: str) -> list[Json]:
        return self._list(
            "logging", "v2", ("projects", "metrics"), "metrics", parent=f"projects/{project_id}"
        )

    def list_alert_policies(self, project_id: str) -> list[Json]:
        return self._list(
            "monitoring",
            "v3",
            ("projects", "alertPolicies"),
            "alertPolicies",
            name=f"projects/{project_id}",
        )

    # -- Compute Engine resources -----------------------------------------

    def get_compute_project(self, project_id: str) -> Json:
        return self._call("compute", "v1", ("projects",), "get", project=project_id)

    def _aggregated(self, collection: str, project_id: str) -> list[Json]:
        return self._list(
            "compute", "v1", (collection,), "items", method="aggregatedList", project=project_id
        )

    def list_instances(self, project_id: str) -> list[Json]:
        return self._aggregated("instances", project_id)

    def list_backend_services(self, project_id: str) -> list[Json]:
        return self._aggregated("backendServices", project_id)

    def list_target_https_proxies(self, project_id: str) -> list[Json]:
        return self._aggregated("targetHttpsProxies", project_id)

    def list_target_ssl_proxies(self, project_id: str) -> list[Json]:
        return self._list("compute", "v1", ("targetSslProxies",), "items", project=project_id)

    def list_ssl_policies(self, project_id: str) -> list[Json]:
        return self._aggregated("sslPolicies", project_id)

    def list_regions(self, project_id: str) -> list[Json]:
        return self._list("compute", "v1", ("regions",), "items", project=project_id)

    # -- Cloud Storage ----------------------------------------------------

    def list_buckets(self, project_id: str) -> list[Json]:
        return self._list("storage", "v1", ("buckets",), "items", project=project_id)

    def get_bucket_iam_policy(self, bucket: str) -> Json:
        return self._call(
            "storage",
            "v1",
            ("buckets",),
            "getIamPolicy",
            bucket=bucket,
            optionsRequestedPolicyVersion=3,
        )

    # -- Cloud SQL --------------------------------------------------------

    def list_sql_instances(self, project_id: str) -> list[Json]:
        return self._list("sqladmin", "v1", ("instances",), "items", project=project_id)

    # -- BigQuery ---------------------------------------------------------

    def list_datasets(self, project_id: str) -> list[Json]:
        return self._list("bigquery", "v2", ("datasets",), "datasets", projectId=project_id)

    def get_dataset(self, project_id: str, dataset_id: str) -> Json:
        return self._call(
            "bigquery", "v2", ("datasets",), "get", projectId=project_id, datasetId=dataset_id
        )

    def list_tables(self, project_id: str, dataset_id: str) -> list[Json]:
        return self._list(
            "bigquery", "v2", ("tables",), "tables", projectId=project_id, datasetId=dataset_id
        )

    def get_table(self, project_id: str, dataset_id: str, table_id: str) -> Json:
        return self._call(
            "bigquery",
            "v2",
            ("tables",),
            "get",
            projectId=project_id,
            datasetId=dataset_id,
            tableId=table_id,
        )

    # -- Dataproc ---------------------------------------------------------

    def list_dataproc_clusters(self, project_id: str, region: str) -> list[Json]:
        return self._list(
            "dataproc",
            "v1",
            ("projects", "regions", "clusters"),
            "clusters",
            projectId=project_id,
            region=region,
        )

    # -- Google Kubernetes Engine ----------------------------------------

    def list_gke_clusters(self, project_id: str) -> list[Json]:
        return self._list(
            "container",
            "v1",
            ("projects", "locations", "clusters"),
            "clusters",
            parent=f"projects/{project_id}/locations/-",
        )

    def list_gke_node_pools(self, project_id: str, location: str, cluster_name: str) -> list[Json]:
        return self._list(
            "container",
            "v1",
            ("projects", "locations", "clusters", "nodePools"),
            "nodePools",
            parent=f"projects/{project_id}/locations/{location}/clusters/{cluster_name}",
        )


def items_key_for_aggregated(path: tuple[str, ...]) -> str:
    """Compute ``aggregatedList`` nests items per scope under the collection name."""
    return path[-1]


def create_discovery_api(quota_project: str | None = None) -> DiscoveryGcpApi:
    """Build a ``DiscoveryGcpApi`` using Application Default Credentials."""
    import google.auth  # noqa: PLC0415 - optional dependency, imported on demand
    from googleapiclient import discovery  # noqa: PLC0415 - optional dependency

    credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    with_quota_project = getattr(credentials, "with_quota_project", None)
    if quota_project and with_quota_project is not None:
        credentials = with_quota_project(quota_project)

    def factory(api: str, version: str) -> Any:
        return discovery.build(
            api, version, credentials=credentials, cache_discovery=False, static_discovery=True
        )

    return DiscoveryGcpApi(factory)
