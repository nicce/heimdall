"""Tests for BigQuery (CIS GCP §7) and Dataproc (CIS GCP §8) checks."""

from __future__ import annotations

from secassess.core import Status
from secassess.providers.gcp.checks.bigquery import (
    DatasetDefaultCmek,
    NoPublicDatasets,
    TableCmek,
)
from secassess.providers.gcp.checks.dataproc import DataprocCmek
from secassess.providers.gcp.errors import ApiDisabledError, PermissionDeniedError
from tests.providers.gcp.fake import FakeGcpApi, api_with_projects, make_env, run_check

KEY = "projects/kms/locations/eu/keyRings/r/cryptoKeys/k"


def _datasets(*names: str) -> FakeGcpApi:
    return api_with_projects("p1").set(
        "list_datasets",
        "p1",
        value=[{"id": f"p1:{n}", "datasetReference": {"datasetId": n}} for n in names],
    )


def test_public_datasets() -> None:
    """REQ-0004-24"""
    api = _datasets("public", "auth", "private", "broken")
    api.set(
        "get_dataset",
        "p1",
        "public",
        value={"access": [{"role": "READER", "iamMember": "allUsers"}]},
    )
    api.set(
        "get_dataset",
        "p1",
        "auth",
        value={"access": [{"role": "READER", "specialGroup": "allAuthenticatedUsers"}]},
    )
    api.set(
        "get_dataset",
        "p1",
        "private",
        value={"access": [{"role": "OWNER", "specialGroup": "projectOwners"}]},
    )
    api.fail("get_dataset", "p1", "broken", error=PermissionDeniedError("denied"))
    findings = {f.resource: f.status for f in run_check(NoPublicDatasets, make_env(api))}
    assert findings == {
        "projects/p1/datasets/public": Status.FAIL,
        "projects/p1/datasets/auth": Status.FAIL,
        "projects/p1/datasets/private": Status.PASS,
        "projects/p1/datasets/broken": Status.ERROR,
    }
    assert [f.status for f in run_check(NoPublicDatasets, make_env(_datasets()))] == [Status.PASS]


def test_table_cmek_skips_views_and_external_tables() -> None:
    """REQ-0004-24"""
    api = _datasets("d", "empty")
    api.set(
        "list_tables",
        "p1",
        "d",
        value=[
            {"tableReference": {"tableId": "cmek"}, "type": "TABLE"},
            {"tableReference": {"tableId": "google"}, "type": "TABLE"},
            {"tableReference": {"tableId": "view"}, "type": "VIEW"},
            {"tableReference": {"tableId": "ext"}, "type": "EXTERNAL"},
        ],
    )
    api.set("get_table", "p1", "d", "cmek", value={"encryptionConfiguration": {"kmsKeyName": KEY}})
    findings = {f.resource: f.status for f in run_check(TableCmek, make_env(api))}
    assert findings == {
        "projects/p1/datasets/d/tables/cmek": Status.PASS,
        "projects/p1/datasets/d/tables/google": Status.FAIL,
        "projects/p1/datasets/empty": Status.PASS,
    }
    assert ("get_table", "p1", "d", "view") not in api.calls


def test_dataset_default_cmek() -> None:
    """REQ-0004-24"""
    api = _datasets("cmek", "google")
    api.set(
        "get_dataset", "p1", "cmek", value={"defaultEncryptionConfiguration": {"kmsKeyName": KEY}}
    )
    findings = {f.resource: f.status for f in run_check(DatasetDefaultCmek, make_env(api))}
    assert findings == {
        "projects/p1/datasets/cmek": Status.PASS,
        "projects/p1/datasets/google": Status.FAIL,
    }


def _regions() -> FakeGcpApi:
    return api_with_projects("p1").set(
        "list_regions", "p1", value=[{"name": "europe-north1"}, {"name": "us-central1"}]
    )


def test_dataproc_clusters_in_all_regions() -> None:
    """REQ-0004-23, REQ-0004-24"""
    api = _regions()
    api.set(
        "list_dataproc_clusters",
        "p1",
        "europe-north1",
        value=[{"clusterName": "cmek", "config": {"encryptionConfig": {"gcePdKmsKeyName": KEY}}}],
    )
    api.set(
        "list_dataproc_clusters",
        "p1",
        "us-central1",
        value=[{"clusterName": "plain", "config": {}}],
    )
    findings = {f.resource: f.status for f in run_check(DataprocCmek, make_env(api))}
    assert findings == {
        "projects/p1/regions/europe-north1/clusters/cmek": Status.PASS,
        "projects/p1/regions/us-central1/clusters/plain": Status.FAIL,
    }
    assert [f.status for f in run_check(DataprocCmek, make_env(_regions()))] == [Status.PASS]


def test_dataproc_api_disabled_skips_project() -> None:
    """REQ-0004-23"""
    api = _regions().fail("list_dataproc_clusters", error=ApiDisabledError("disabled"))
    findings = run_check(DataprocCmek, make_env(api))
    assert [(f.resource, f.status) for f in findings] == [("projects/p1", Status.SKIPPED)]
