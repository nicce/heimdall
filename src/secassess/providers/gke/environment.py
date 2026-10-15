"""Read-only GKE cluster discovery over the shared GCP API."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from secassess.providers.gcp.api import GcpApi, Json


@dataclass(frozen=True, slots=True)
class GkeCluster:
    project_id: str
    location: str
    name: str
    data: Json

    @property
    def resource(self) -> str:
        return f"projects/{self.project_id}/locations/{self.location}/clusters/{self.name}"

    @property
    def target(self) -> str:
        return f"{self.location}/{self.name}"

    def matches(self, targets: frozenset[str]) -> bool:
        """Whether ``LOCATION/NAME`` or the bare cluster name is selected."""
        return self.target in targets or self.name in targets

    @property
    def mode(self) -> str:
        return "AUTOPILOT" if self.data.get("autopilot", {}).get("enabled") is True else "STANDARD"


class GkeEnvironment:
    """GKE scan scope and cached cluster/node-pool discovery."""

    def __init__(
        self,
        api: GcpApi,
        *,
        projects: list[str],
        clusters: list[str] | None = None,
    ) -> None:
        self.api = api
        self.projects = tuple(dict.fromkeys(projects))
        self.cluster_targets = frozenset(clusters or ())
        self._clusters: dict[str, tuple[GkeCluster, ...]] = {}
        self._node_pools: dict[str, tuple[Json, ...]] = {}

    def clusters(self, project_id: str) -> list[GkeCluster]:
        if project_id not in self._clusters:
            discovered: dict[str, GkeCluster] = {}
            for data in self.api.list_gke_clusters(project_id):
                cluster = _cluster(project_id, data)
                if self.cluster_targets and not cluster.matches(self.cluster_targets):
                    continue
                discovered[cluster.resource] = cluster
            self._clusters[project_id] = tuple(discovered[key] for key in sorted(discovered))
        return list(self._clusters[project_id])

    def node_pools(self, cluster: GkeCluster) -> list[Json]:
        if cluster.resource not in self._node_pools:
            pools = self.api.list_gke_node_pools(cluster.project_id, cluster.location, cluster.name)
            self._node_pools[cluster.resource] = tuple(
                sorted(pools, key=lambda pool: str(pool.get("name", "")))
            )
        return list(self._node_pools[cluster.resource])

    def unknown_targets(self) -> set[str]:
        discovered: set[str] = set()
        for project_id in self.projects:
            for cluster in self.clusters(project_id):
                discovered.update((cluster.target, cluster.name))
        return set(self.cluster_targets) - discovered


def _cluster(project_id: str, data: Json) -> GkeCluster:
    name = str(data.get("name", ""))
    location = str(data.get("location") or data.get("zone") or "")
    if not name or not location:
        missing = "name" if not name else "location"
        raise ValueError(f"GKE cluster response is missing {missing}")
    return GkeCluster(
        project_id=project_id,
        location=location,
        name=name,
        data=data,
    )


def nested(data: dict[str, Any], *path: str) -> tuple[bool, Any]:
    """Return whether a nested API field exists and its value."""
    value: Any = data
    for key in path:
        if not isinstance(value, dict) or key not in value:
            return False, None
        value = value[key]
    return True, value
