"""Compute Engine instance checks (CIS GCP §4). GKE nodes are excluded (REQ-0004-03)."""

from __future__ import annotations

from collections.abc import Iterator

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.api import GcpApi, Json
from secassess.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from secassess.providers.gcp.environment import Project

GKE_NODE_LABEL = "goog-gke-node"
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
TRUE_VALUES = frozenset({"true", "1"})


def _last(url: str) -> str:
    return url.rstrip("/").rsplit("/", 1)[-1]


def is_gke_node(instance: Json) -> bool:
    return GKE_NODE_LABEL in (instance.get("labels") or {})


def metadata_items(holder: Json | None) -> dict[str, str]:
    """``metadata.items`` as a dict with lower-cased values."""
    items = ((holder or {}).get("items")) or []
    return {str(i.get("key")): str(i.get("value", "")).strip().lower() for i in items}


def default_service_account(project: Project) -> str:
    return f"{project.number}-compute@developer.gserviceaccount.com"


def instance_resource(project: Project, instance: Json) -> str:
    zone = _last(str(instance.get("zone", "")))
    return f"projects/{project.id}/zones/{zone}/instances/{instance.get('name')}"


class InstanceCheck(GcpCheck):
    """Evaluate every non-GKE instance; ``evaluate_instance`` returns ``None`` if not applicable."""

    def evaluate_instance(
        self, api: GcpApi, project: Project, instance: Json, resource: str
    ) -> Finding | None:
        raise NotImplementedError

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            checked = 0
            for instance in api.list_instances(project.id):
                if is_gke_node(instance):
                    continue
                finding = self.evaluate_instance(
                    api, project, instance, instance_resource(project, instance)
                )
                if finding is not None:
                    checked += 1
                    yield finding
            if not checked:
                yield self.passed(project.resource, "No applicable instances")

        yield from self.per_project(context, evaluate)


def _emails(instance: Json) -> list[str]:
    return [str(sa.get("email", "")) for sa in instance.get("serviceAccounts") or []]


@register
class NoDefaultServiceAccount(InstanceCheck):
    metadata = CheckMetadata(
        id="gcp.compute.no_default_sa",
        title="Instances do not use the default Compute Engine service account",
        description="Instances must run as a dedicated, least-privilege service account.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("4.1"),
        remediation="Stop the instance and change its service account to a dedicated one.",
    )

    def evaluate_instance(
        self, api: GcpApi, project: Project, instance: Json, resource: str
    ) -> Finding | None:
        if default_service_account(project) in _emails(instance):
            return self.failed(resource, "Instance uses the default Compute Engine service account")
        return self.passed(resource, "Instance does not use the default service account")


@register
class NoDefaultServiceAccountFullAccess(InstanceCheck):
    metadata = CheckMetadata(
        id="gcp.compute.no_default_sa_full_access",
        title="Instances do not use the default service account with full API access",
        description=(
            "Instances must not combine the default Compute Engine service account with the "
            "cloud-platform access scope."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("4.2"),
        remediation="Use a dedicated service account, or restrict the instance's access scopes.",
    )

    def evaluate_instance(
        self, api: GcpApi, project: Project, instance: Json, resource: str
    ) -> Finding | None:
        default = default_service_account(project)
        for sa in instance.get("serviceAccounts") or []:
            if sa.get("email") == default and CLOUD_PLATFORM_SCOPE in (sa.get("scopes") or []):
                return self.failed(
                    resource, "Instance uses the default service account with full API access"
                )
        return self.passed(resource, "No default service account with full API access")


@register
class BlockProjectSshKeys(InstanceCheck):
    metadata = CheckMetadata(
        id="gcp.compute.block_project_ssh_keys",
        title="Instances block project-wide SSH keys",
        description="Instances must set the metadata key block-project-ssh-keys to true.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("4.3"),
        remediation="Set instance metadata block-project-ssh-keys=true.",
    )

    def evaluate_instance(
        self, api: GcpApi, project: Project, instance: Json, resource: str
    ) -> Finding | None:
        if metadata_items(instance.get("metadata")).get("block-project-ssh-keys") == "true":
            return self.passed(resource, "Project-wide SSH keys are blocked")
        return self.failed(resource, "Project-wide SSH keys are not blocked")


@register
class OsLoginEnabled(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.compute.os_login_enabled",
        title="OS Login is enabled for the project",
        description=(
            "Project common instance metadata must set enable-oslogin=true, and no instance "
            "may override it with false."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("4.4"),
        remediation=(
            "Set enable-oslogin=true in project metadata and remove instance-level overrides."
        ),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            common = api.get_compute_project(project.id).get("commonInstanceMetadata")
            if metadata_items(common).get("enable-oslogin") in TRUE_VALUES:
                yield self.passed(project.resource, "OS Login is enabled in project metadata")
            else:
                yield self.failed(project.resource, "OS Login is not enabled in project metadata")
            for instance in api.list_instances(project.id):
                if is_gke_node(instance):
                    continue
                value = metadata_items(instance.get("metadata")).get("enable-oslogin")
                if value is not None and value not in TRUE_VALUES:
                    yield self.failed(
                        instance_resource(project, instance),
                        "Instance metadata disables OS Login",
                        {"enable-oslogin": value},
                    )

        yield from self.per_project(context, evaluate)


@register
class SerialPortDisabled(InstanceCheck):
    metadata = CheckMetadata(
        id="gcp.compute.serial_port_disabled",
        title="Interactive serial port access is disabled",
        description=(
            "The effective serial-port-enable metadata (instance value, else project value) "
            "must not be true."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("4.5"),
        remediation="Remove serial-port-enable or set it to false on instances and the project.",
    )

    def evaluate_instance(
        self, api: GcpApi, project: Project, instance: Json, resource: str
    ) -> Finding | None:
        value = metadata_items(instance.get("metadata")).get("serial-port-enable")
        if value is None:
            common = api.get_compute_project(project.id).get("commonInstanceMetadata")
            value = metadata_items(common).get("serial-port-enable")
        if value in TRUE_VALUES:
            return self.failed(resource, "Serial port access is enabled")
        return self.passed(resource, "Serial port access is disabled")


@register
class NoIpForwarding(InstanceCheck):
    metadata = CheckMetadata(
        id="gcp.compute.no_ip_forwarding",
        title="IP forwarding is not enabled on instances",
        description="Instances must not have canIpForward enabled.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("4.6"),
        remediation="Recreate the instance with IP forwarding disabled.",
    )

    def evaluate_instance(
        self, api: GcpApi, project: Project, instance: Json, resource: str
    ) -> Finding | None:
        if instance.get("canIpForward"):
            return self.failed(resource, "IP forwarding is enabled")
        return self.passed(resource, "IP forwarding is disabled")


@register
class ShieldedVm(InstanceCheck):
    metadata = CheckMetadata(
        id="gcp.compute.shielded_vm",
        title="Instances are launched with Shielded VM enabled",
        description="Instances must have vTPM and integrity monitoring enabled.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("4.8"),
        remediation="Stop the instance and enable vTPM and integrity monitoring.",
    )

    def evaluate_instance(
        self, api: GcpApi, project: Project, instance: Json, resource: str
    ) -> Finding | None:
        config = instance.get("shieldedInstanceConfig") or {}
        evidence = {
            "enableVtpm": bool(config.get("enableVtpm")),
            "enableIntegrityMonitoring": bool(config.get("enableIntegrityMonitoring")),
        }
        if all(evidence.values()):
            return self.passed(resource, "Shielded VM is enabled", evidence)
        return self.failed(resource, "Shielded VM is not fully enabled", evidence)


@register
class NoPublicIp(InstanceCheck):
    metadata = CheckMetadata(
        id="gcp.compute.no_public_ip",
        title="Instances do not have public IP addresses",
        description="Instance network interfaces must not have external access configs.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("4.9"),
        remediation="Remove external IPs; use Cloud NAT, IAP or a load balancer instead.",
    )

    def evaluate_instance(
        self, api: GcpApi, project: Project, instance: Json, resource: str
    ) -> Finding | None:
        external = [
            str(c.get("natIP", "ephemeral"))
            for nic in instance.get("networkInterfaces") or []
            for c in nic.get("accessConfigs") or []
        ]
        if external:
            return self.failed(resource, "Instance has a public IP", {"external_ips": external})
        return self.passed(resource, "Instance has no public IP")


@register
class ConfidentialComputing(InstanceCheck):
    metadata = CheckMetadata(
        id="gcp.compute.confidential_computing",
        title="Confidential Computing is enabled on N2D instances",
        description=(
            "Instances with an N2D machine type must enable Confidential Computing. "
            "Other machine types are not evaluated."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("4.11"),
        remediation="Recreate the instance with Confidential VM service enabled.",
    )

    def evaluate_instance(
        self, api: GcpApi, project: Project, instance: Json, resource: str
    ) -> Finding | None:
        machine_type = _last(str(instance.get("machineType", "")))
        if not machine_type.startswith("n2d-"):
            return None
        evidence = {"machine_type": machine_type}
        if (instance.get("confidentialInstanceConfig") or {}).get("enableConfidentialCompute"):
            return self.passed(resource, "Confidential Computing is enabled", evidence)
        return self.failed(resource, "Confidential Computing is disabled", evidence)
