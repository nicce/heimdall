"""BigQuery checks (CIS GCP §7)."""

from __future__ import annotations

from collections.abc import Iterator
from functools import partial

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.api import GcpApi, Json
from secassess.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from secassess.providers.gcp.environment import Project

PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})
UNENCRYPTABLE_TABLE_TYPES = frozenset({"VIEW", "EXTERNAL"})


def dataset_id(dataset: Json) -> str:
    reference = dataset.get("datasetReference") or {}
    return str(reference.get("datasetId") or str(dataset.get("id", "")).rsplit(":", 1)[-1])


def table_id(table: Json) -> str:
    reference = table.get("tableReference") or {}
    return str(reference.get("tableId") or str(table.get("id", "")).rsplit(".", 1)[-1])


def dataset_resource(project: Project, dataset: str) -> str:
    return f"projects/{project.id}/datasets/{dataset}"


def public_access_entries(dataset: Json) -> list[str]:
    """Access entries that grant ``allUsers`` or ``allAuthenticatedUsers``."""
    found = []
    for entry in dataset.get("access") or []:
        member = entry.get("iamMember") or entry.get("specialGroup")
        if member in PUBLIC_MEMBERS:
            found.append(f"{entry.get('role', '')} -> {member}")
    return found


class DatasetCheck(GcpCheck):
    """Evaluate every dataset of every project, isolating errors per dataset."""

    def evaluate_dataset(
        self, api: GcpApi, project: Project, dataset: str, resource: str
    ) -> Iterator[Finding]:
        raise NotImplementedError

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            datasets = api.list_datasets(project.id)
            for dataset in datasets:
                name = dataset_id(dataset)
                resource = dataset_resource(project, name)
                yield from self.guarded(
                    resource, partial(self.evaluate_dataset, api, project, name, resource)
                )
            if not datasets:
                yield self.passed(project.resource, "No BigQuery datasets")

        yield from self.per_project(context, evaluate)


@register
class NoPublicDatasets(DatasetCheck):
    metadata = CheckMetadata(
        id="gcp.bigquery.no_public_datasets",
        title="BigQuery datasets are not publicly accessible",
        description="Dataset access must not include allUsers or allAuthenticatedUsers.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("7.1"),
        remediation="Remove allUsers and allAuthenticatedUsers from the dataset's access list.",
    )

    def evaluate_dataset(
        self, api: GcpApi, project: Project, dataset: str, resource: str
    ) -> Iterator[Finding]:
        public = public_access_entries(api.get_dataset(project.id, dataset))
        if public:
            yield self.failed(resource, "Dataset is publicly accessible", {"access": public})
        else:
            yield self.passed(resource, "Dataset is not publicly accessible")


@register
class TableCmek(DatasetCheck):
    metadata = CheckMetadata(
        id="gcp.bigquery.table_cmek",
        title="BigQuery tables are encrypted with customer-managed keys",
        description=(
            "Tables (excluding views and external tables) must use a Cloud KMS key. "
            "This check makes one API call per table; exclude it with --exclude-check "
            "for very large estates."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("7.2"),
        remediation="Recreate or copy the table with a customer-managed encryption key.",
    )

    def evaluate_dataset(
        self, api: GcpApi, project: Project, dataset: str, resource: str
    ) -> Iterator[Finding]:
        checked = 0
        for table in api.list_tables(project.id, dataset):
            if str(table.get("type", "TABLE")) in UNENCRYPTABLE_TABLE_TYPES:
                continue
            checked += 1
            name = table_id(table)
            table_resource = f"{resource}/tables/{name}"
            yield from self.guarded(
                table_resource, partial(self._table, api, project, dataset, name, table_resource)
            )
        if not checked:
            yield self.passed(resource, "No tables to evaluate")

    def _table(
        self, api: GcpApi, project: Project, dataset: str, table: str, resource: str
    ) -> Iterator[Finding]:
        details = api.get_table(project.id, dataset, table)
        key = (details.get("encryptionConfiguration") or {}).get("kmsKeyName")
        if key:
            yield self.passed(resource, "Table uses a customer-managed key", {"kms_key": key})
        else:
            yield self.failed(resource, "Table uses Google-managed encryption")


@register
class DatasetDefaultCmek(DatasetCheck):
    metadata = CheckMetadata(
        id="gcp.bigquery.dataset_default_cmek",
        title="BigQuery datasets have a default customer-managed key",
        description="Datasets must set defaultEncryptionConfiguration.kmsKeyName.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("7.3"),
        remediation="Set a default Cloud KMS key on the dataset.",
    )

    def evaluate_dataset(
        self, api: GcpApi, project: Project, dataset: str, resource: str
    ) -> Iterator[Finding]:
        details = api.get_dataset(project.id, dataset)
        key = (details.get("defaultEncryptionConfiguration") or {}).get("kmsKeyName")
        if key:
            yield self.passed(resource, "Dataset has a default CMEK", {"kms_key": key})
        else:
            yield self.failed(resource, "Dataset has no default CMEK")
