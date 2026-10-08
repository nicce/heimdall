"""In-memory ``GcpApi`` fake and helpers for GCP provider tests."""

from __future__ import annotations

import copy
from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from secassess.core import Check, Finding, Runner, ScanContext, Status
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.environment import GcpEnvironment
from tests.conftest import FIXED_TIME

Key = tuple[str, ...]


class FakeGcpApi:
    """Responses and errors keyed by ``(method, *args)``.

    An error keyed by ``(method,)`` applies to every call of that method.
    """

    def __init__(self) -> None:
        self.responses: dict[Key, Any] = {}
        self.errors: dict[Key, Exception] = {}
        self.calls: list[Key] = []

    def set(self, method: str, *args: str, value: Any) -> FakeGcpApi:
        self.responses[(method, *args)] = value
        return self

    def fail(self, method: str, *args: str, error: Exception) -> FakeGcpApi:
        self.errors[(method, *args)] = error
        return self

    def _get(self, method: str, args: Iterable[str], default: Any) -> Any:
        key = (method, *args)
        self.calls.append(key)
        for error_key in (key, (method,)):
            if error_key in self.errors:
                raise self.errors[error_key]
        return copy.deepcopy(self.responses.get(key, default))

    def _one(self, method: str, *args: str) -> Json:
        result: Json = self._get(method, args, {})
        return result

    def _many(self, method: str, *args: str) -> list[Json]:
        result: list[Json] = self._get(method, args, [])
        return result

    def get_project(self, project_id: str) -> Json:
        return self._one("get_project", project_id)

    def get_folder(self, folder: str) -> Json:
        return self._one("get_folder", folder)

    def list_folders(self, parent: str) -> list[Json]:
        return self._many("list_folders", parent)

    def list_projects(self, parent: str) -> list[Json]:
        return self._many("list_projects", parent)

    def get_iam_policy(self, resource: str) -> Json:
        return self._one("get_iam_policy", resource)

    def list_service_accounts(self, project_id: str) -> list[Json]:
        return self._many("list_service_accounts", project_id)

    def list_user_managed_keys(self, service_account: str) -> list[Json]:
        return self._many("list_user_managed_keys", service_account)

    def list_crypto_keys(self, project_id: str) -> list[Json]:
        return self._many("list_crypto_keys", project_id)

    def get_crypto_key_iam_policy(self, crypto_key: str) -> Json:
        return self._one("get_crypto_key_iam_policy", crypto_key)

    def list_api_keys(self, project_id: str) -> list[Json]:
        return self._many("list_api_keys", project_id)

    def list_essential_contacts(self, resource: str) -> list[Json]:
        return self._many("list_essential_contacts", resource)

    def get_effective_org_policy(self, resource: str, constraint: str) -> Json:
        return self._one("get_effective_org_policy", resource, constraint)

    def list_sinks(self, resource: str) -> list[Json]:
        return self._many("list_sinks", resource)

    def get_log_bucket(self, name: str) -> Json:
        return self._one("get_log_bucket", name)

    def get_storage_bucket(self, bucket: str) -> Json:
        return self._one("get_storage_bucket", bucket)

    def get_service(self, project_id: str, service: str) -> Json:
        return self._one("get_service", project_id, service)

    def list_networks(self, project_id: str) -> list[Json]:
        return self._many("list_networks", project_id)

    def list_subnetworks(self, project_id: str) -> list[Json]:
        return self._many("list_subnetworks", project_id)

    def list_firewalls(self, project_id: str) -> list[Json]:
        return self._many("list_firewalls", project_id)

    def list_managed_zones(self, project_id: str) -> list[Json]:
        return self._many("list_managed_zones", project_id)

    def list_dns_policies(self, project_id: str) -> list[Json]:
        return self._many("list_dns_policies", project_id)

    def list_log_metrics(self, project_id: str) -> list[Json]:
        return self._many("list_log_metrics", project_id)

    def list_alert_policies(self, project_id: str) -> list[Json]:
        return self._many("list_alert_policies", project_id)

    def list_instances(self, project_id: str) -> list[Json]:
        return self._many("list_instances", project_id)

    def list_backend_services(self, project_id: str) -> list[Json]:
        return self._many("list_backend_services", project_id)

    def list_target_https_proxies(self, project_id: str) -> list[Json]:
        return self._many("list_target_https_proxies", project_id)

    def list_target_ssl_proxies(self, project_id: str) -> list[Json]:
        return self._many("list_target_ssl_proxies", project_id)

    def list_ssl_policies(self, project_id: str) -> list[Json]:
        return self._many("list_ssl_policies", project_id)

    def list_regions(self, project_id: str) -> list[Json]:
        return self._many("list_regions", project_id)

    def list_buckets(self, project_id: str) -> list[Json]:
        return self._many("list_buckets", project_id)

    def list_sql_instances(self, project_id: str) -> list[Json]:
        return self._many("list_sql_instances", project_id)

    def list_datasets(self, project_id: str) -> list[Json]:
        return self._many("list_datasets", project_id)

    def get_compute_project(self, project_id: str) -> Json:
        return self._one("get_compute_project", project_id)

    def get_bucket_iam_policy(self, bucket: str) -> Json:
        return self._one("get_bucket_iam_policy", bucket)

    def get_dataset(self, project_id: str, dataset_id: str) -> Json:
        return self._one("get_dataset", project_id, dataset_id)

    def list_tables(self, project_id: str, dataset_id: str) -> list[Json]:
        return self._many("list_tables", project_id, dataset_id)

    def get_table(self, project_id: str, dataset_id: str, table_id: str) -> Json:
        return self._one("get_table", project_id, dataset_id, table_id)

    def list_dataproc_clusters(self, project_id: str, region: str) -> list[Json]:
        return self._many("list_dataproc_clusters", project_id, region)

    def list_gke_clusters(self, project_id: str) -> list[Json]:
        return self._many("list_gke_clusters", project_id)

    def list_gke_node_pools(self, project_id: str, location: str, cluster_name: str) -> list[Json]:
        return self._many("list_gke_node_pools", project_id, location, cluster_name)


def project_json(project_id: str, number: str = "1", parent: str = "organizations/9") -> Json:
    return {
        "name": f"projects/{number}",
        "projectId": project_id,
        "parent": parent,
        "state": "ACTIVE",
    }


def api_with_projects(*project_ids: str, parent: str = "organizations/9") -> FakeGcpApi:
    api = FakeGcpApi()
    for index, project_id in enumerate(project_ids, start=1):
        api.set("get_project", project_id, value=project_json(project_id, str(index), parent))
    return api


def make_env(
    api: FakeGcpApi, projects: Iterable[str] = ("p1",), org_id: str | None = "9", **kwargs: Any
) -> GcpEnvironment:
    return GcpEnvironment(api, org_id=org_id, projects=projects, clock=lambda: FIXED_TIME, **kwargs)


def run_check(check_cls: type[Check], env: GcpEnvironment) -> list[Finding]:
    result = Runner(clock=lambda: FIXED_TIME).run([check_cls], ScanContext(clients={"gcp": env}))
    return list(result.findings)


def statuses(findings: Iterable[Finding]) -> list[Status]:
    return [f.status for f in findings]


def days_ago(days: int) -> str:
    return (FIXED_TIME - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


def policy(*bindings: tuple[str, list[str]], **extra: Any) -> Json:
    return {"bindings": [{"role": r, "members": m} for r, m in bindings], **extra}
