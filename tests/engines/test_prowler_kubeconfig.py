"""REQ-0010-46, REQ-0010-47, REQ-0010-48: in-cluster context discovery."""

from __future__ import annotations

from pathlib import Path

import pytest

from secassess.core import ScanContext, SkipCheck
from secassess.engines.prowler import kubeconfig
from secassess.engines.prowler.checks import ProwlerKubernetesScan

KUBECONFIG = """\
apiVersion: v1
clusters:
- cluster: {server: https://1.2.3.4}
  name: gke_proj-a_europe-north1_prod
contexts:
- context:
    cluster: gke_proj-a_europe-north1_prod
    user: gke_proj-a_europe-north1_prod
  name: gke_proj-a_europe-north1_prod
- context: {cluster: minikube, user: minikube}
  name: minikube
users:
- name: gke_proj-a_europe-north1_prod
"""


class _Cluster:
    def __init__(self, project_id: str, location: str, name: str) -> None:
        self.project_id, self.location, self.name = project_id, location, name


class _Env:
    projects = ("proj-a",)

    def __init__(self, clusters: list[_Cluster]) -> None:
        self._clusters = clusters

    def clusters(self, project_id: str) -> list[_Cluster]:
        return self._clusters


def _context(env: _Env, **targets: object) -> ScanContext:
    return ScanContext(targets=targets, clients={"gke": env})


@pytest.fixture
def kubeconfig_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "config"
    path.write_text(KUBECONFIG)
    monkeypatch.setenv("KUBECONFIG", str(path))
    return path


def test_gke_context_names_ignores_other_and_missing_files(
    kubeconfig_file: Path, tmp_path: Path
) -> None:
    env = {"KUBECONFIG": f"{tmp_path / 'absent'}:{kubeconfig_file}"}
    assert kubeconfig.gke_context_names(env) == {"gke_proj-a_europe-north1_prod"}


def test_matching_context_is_used(kubeconfig_file: Path) -> None:
    env = _Env([_Cluster("proj-a", "europe-north1", "prod")])
    [invocation] = ProwlerKubernetesScan().invocations(_context(env))
    assert list(invocation.arguments) == ["--context", "gke_proj-a_europe-north1_prod"]


def test_explicit_context_overrides_discovery(kubeconfig_file: Path) -> None:
    env = _Env([_Cluster("proj-a", "europe-north1", "prod")])
    [invocation] = ProwlerKubernetesScan().invocations(_context(env, kube_contexts=["mine"]))
    assert list(invocation.arguments) == ["--context", "mine"]


def test_missing_context_skips_with_exact_command(kubeconfig_file: Path) -> None:
    env = _Env([_Cluster("proj-a", "europe-north1", "other")])
    with pytest.raises(SkipCheck) as info:
        ProwlerKubernetesScan().invocations(_context(env))
    message = str(info.value)
    assert (
        "gcloud container clusters get-credentials other --location europe-north1 "
        "--project proj-a" in message
    )
    assert "--no-in-cluster" in message


def test_no_clusters_skips(kubeconfig_file: Path) -> None:
    with pytest.raises(SkipCheck, match="No GKE clusters"):
        ProwlerKubernetesScan().invocations(_context(_Env([])))
