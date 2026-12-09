"""Read-only discovery of workload images and manifests through the Kubernetes API.

Only Pod, Deployment, StatefulSet, DaemonSet, Job and CronJob objects are listed. Secrets,
ConfigMaps and every other kind are never requested, and literal environment values are dropped
before manifests are written to disk.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

WORKLOAD_KINDS = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob")
_API_VERSIONS = {
    "Pod": "v1",
    "Deployment": "apps/v1",
    "StatefulSet": "apps/v1",
    "DaemonSet": "apps/v1",
    "Job": "batch/v1",
    "CronJob": "batch/v1",
}
_DIGEST = re.compile(r"^(?:[a-z-]+://)?(\S+@sha256:[0-9a-f]{64})$")
_FILE_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]+")


class WorkloadError(Exception):
    """The Kubernetes API could not be read."""


@dataclass(frozen=True, slots=True)
class WorkloadSnapshot:
    """Images and manifests of one kube context."""

    images: Sequence[str] = ()
    manifests: Sequence[Mapping[str, Any]] = field(default_factory=tuple)


def image_references(pods: Iterable[Mapping[str, Any]]) -> list[str]:
    """Unique image references of running pods, digest-qualified when the node reports one."""
    found: dict[str, None] = {}
    for pod in pods:
        spec = pod.get("spec") or {}
        status = pod.get("status") or {}
        digests: dict[str, str] = {}
        for key in ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses"):
            for entry in status.get(key) or []:
                match = _DIGEST.search(str(entry.get("imageID") or ""))
                if match:
                    digests[str(entry.get("name"))] = match.group(1)
        for key in ("containers", "initContainers"):
            for container in spec.get(key) or []:
                image = container.get("image")
                if not image:
                    continue
                found[digests.get(str(container.get("name")), str(image))] = None
    return list(found)


def sanitize_manifest(manifest: Mapping[str, Any], kind: str) -> dict[str, Any]:
    """Copy a workload object without status, managed fields or literal environment values."""
    cleaned: dict[str, Any] = _strip(dict(manifest))
    cleaned["kind"] = kind
    cleaned["apiVersion"] = _API_VERSIONS[kind]
    cleaned.pop("status", None)
    metadata = cleaned.get("metadata")
    if isinstance(metadata, dict):
        metadata.pop("managedFields", None)
        metadata.pop("annotations", None)
    return cleaned


def _strip(value: Any) -> Any:
    if isinstance(value, dict):
        result = {key: _strip(item) for key, item in value.items()}
        if "name" in result and "value" in result and isinstance(result["value"], str):
            result["value"] = ""
        return result
    if isinstance(value, list):
        return [_strip(item) for item in value]
    return value


def write_manifests(manifests: Iterable[Mapping[str, Any]], directory: Path) -> int:
    """Write each manifest as ``<kind>-<namespace>-<name>.yaml`` (JSON is valid YAML)."""
    count = 0
    for manifest in manifests:
        if manifest.get("kind") not in WORKLOAD_KINDS:
            continue
        metadata = manifest.get("metadata") or {}
        stem = _FILE_UNSAFE.sub(
            "_", f"{manifest['kind']}-{metadata.get('namespace', '')}-{metadata.get('name', count)}"
        )
        (directory / f"{stem}.yaml").write_text(json.dumps(manifest), encoding="utf-8")
        count += 1
    return count


class KubeWorkloadReader:
    """Lists workload objects of a kubeconfig context with the official client (read-only)."""

    def read(self, kube_context: str) -> WorkloadSnapshot:
        try:
            from kubernetes import client, config  # noqa: PLC0415 - optional at import time
            from kubernetes.client.exceptions import ApiException  # noqa: PLC0415
            from kubernetes.config.config_exception import ConfigException  # noqa: PLC0415
        except ImportError as exc:
            raise WorkloadError("the kubernetes client library is not installed") from exc
        try:
            api_client = config.new_client_from_config(context=kube_context)
            core = client.CoreV1Api(api_client)
            apps = client.AppsV1Api(api_client)
            batch = client.BatchV1Api(api_client)
            listings = {
                "Pod": core.list_pod_for_all_namespaces,
                "Deployment": apps.list_deployment_for_all_namespaces,
                "StatefulSet": apps.list_stateful_set_for_all_namespaces,
                "DaemonSet": apps.list_daemon_set_for_all_namespaces,
                "Job": batch.list_job_for_all_namespaces,
                "CronJob": batch.list_cron_job_for_all_namespaces,
            }
            objects = {
                kind: [api_client.sanitize_for_serialization(item) for item in call().items]
                for kind, call in listings.items()
            }
        except ConfigException as exc:
            raise WorkloadError(f"could not load kube context {kube_context}: {exc}") from exc
        except ApiException as exc:
            raise WorkloadError(
                f"kubernetes API error for {kube_context}: HTTP {exc.status} {exc.reason}"
            ) from exc
        except OSError as exc:
            raise WorkloadError(f"could not reach {kube_context}: {exc}") from exc
        return snapshot_from_objects(objects)


def snapshot_from_objects(objects: Mapping[str, Sequence[Mapping[str, Any]]]) -> WorkloadSnapshot:
    pods = objects.get("Pod", ())
    manifests: list[Mapping[str, Any]] = []
    for kind in WORKLOAD_KINDS:
        for item in objects.get(kind, ()):
            metadata = item.get("metadata") or {}
            # Pods created by a controller repeat their controller's template.
            if kind == "Pod" and metadata.get("ownerReferences"):
                continue
            manifests.append(sanitize_manifest(item, kind))
    return WorkloadSnapshot(images=image_references(pods), manifests=manifests)
