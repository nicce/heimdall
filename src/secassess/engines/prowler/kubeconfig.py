"""Read-only discovery of kubeconfig contexts that belong to GKE clusters."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

# gcloud names contexts gke_<project>_<location>_<cluster>.
_NAME = re.compile(r"""^\s*-?\s*name:\s*["']?(gke_[^\s"']+)["']?\s*$""", re.MULTILINE)


def kubeconfig_paths(environ: Mapping[str, str] | None = None) -> list[Path]:
    env = environ if environ is not None else os.environ
    raw = env.get("KUBECONFIG")
    if raw:
        return [Path(part) for part in raw.split(os.pathsep) if part]
    return [Path(env.get("HOME", "~")).expanduser() / ".kube" / "config"]


def gke_context_names(environ: Mapping[str, str] | None = None) -> set[str]:
    """Names of gcloud-style GKE contexts. Missing or unreadable files are ignored."""
    names: set[str] = set()
    for path in kubeconfig_paths(environ):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        names.update(_NAME.findall(text))
    return names


def context_name(project_id: str, location: str, cluster: str) -> str:
    return f"gke_{project_id}_{location}_{cluster}"


def credentials_command(project_id: str, location: str, cluster: str) -> str:
    return (
        f"gcloud container clusters get-credentials {cluster} "
        f"--location {location} --project {project_id}"
    )


def match_contexts(
    clusters: Iterable[tuple[str, str, str]], available: set[str]
) -> tuple[list[str], list[tuple[str, str, str]]]:
    """Split ``(project, location, cluster)`` tuples into matched contexts and unmatched."""
    matched: list[str] = []
    missing: list[tuple[str, str, str]] = []
    for project_id, location, cluster in clusters:
        name = context_name(project_id, location, cluster)
        if name in available:
            matched.append(name)
        else:
            missing.append((project_id, location, cluster))
    return matched, missing
