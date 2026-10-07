"""Dataproc checks (CIS GCP §8)."""

from __future__ import annotations

from collections.abc import Iterator

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from secassess.providers.gcp.environment import Project


@register
class DataprocCmek(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.dataproc.cmek",
        title="Dataproc clusters are encrypted with customer-managed keys",
        description=("Clusters in every region must set config.encryptionConfig.gcePdKmsKeyName."),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("8.1"),
        remediation="Recreate the cluster with a Cloud KMS key for persistent disks.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            found = 0
            for region in api.list_regions(project.id):
                name = str(region.get("name", ""))
                for cluster in api.list_dataproc_clusters(project.id, name):
                    found += 1
                    cluster_name = cluster.get("clusterName")
                    resource = f"projects/{project.id}/regions/{name}/clusters/{cluster_name}"
                    config = (cluster.get("config") or {}).get("encryptionConfig") or {}
                    key = config.get("gcePdKmsKeyName")
                    if key:
                        yield self.passed(resource, "Cluster uses a CMEK", {"kms_key": key})
                    else:
                        yield self.failed(resource, "Cluster uses Google-managed encryption")
            if not found:
                yield self.passed(project.resource, "No Dataproc clusters")

        yield from self.per_project(context, evaluate)
