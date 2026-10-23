"""Resource hierarchy discovery and the ``gcp`` client handed to checks."""

from __future__ import annotations

import fnmatch
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from heimdall.providers.gcp.api import GcpApi, Json

ACTIVE = "ACTIVE"


@dataclass(frozen=True, slots=True)
class Project:
    """A project in scope. ``ancestors`` lists parent resources, nearest first."""

    id: str
    number: str
    ancestors: tuple[str, ...] = ()

    @property
    def resource(self) -> str:
        return f"projects/{self.id}"


@dataclass(frozen=True, slots=True)
class GcpScope:
    """Resolved hierarchy safe to pass between independent provider workers."""

    projects: tuple[Project, ...]
    folders: tuple[str, ...]


class GcpEnvironment:
    """Scope, hierarchy and API access for GCP checks (``context.client("gcp")``)."""

    def __init__(  # noqa: PLR0913 - keyword-only scope options
        self,
        api: GcpApi,
        *,
        org_id: str | None = None,
        folders: Iterable[str] = (),
        projects: Iterable[str] = (),
        exclude_projects: Iterable[str] = (),
        allowed_domains: Iterable[str] = (),
        monitoring_project: str | None = None,
        clock: Callable[[], datetime] | None = None,
        resolved_scope: GcpScope | None = None,
    ) -> None:
        self.api = api
        self.org_id = _strip_prefix(org_id, "organizations/") if org_id else None
        self.folder_targets = tuple(_strip_prefix(f, "folders/") for f in folders)
        self.project_targets = tuple(projects)
        self.exclude_projects = tuple(exclude_projects)
        self.allowed_domains = tuple(d.lower() for d in allowed_domains)
        self.monitoring_project = monitoring_project or None
        self._clock = clock or (lambda: datetime.now(UTC))
        self._projects = list(resolved_scope.projects) if resolved_scope is not None else None
        self._folders = list(resolved_scope.folders) if resolved_scope is not None else []
        self._ancestor_cache: dict[str, tuple[str, ...]] = {}

    @property
    def org_resource(self) -> str | None:
        return f"organizations/{self.org_id}" if self.org_id else None

    def now(self) -> datetime:
        return self._clock()

    def projects(self) -> list[Project]:
        """Active projects in scope, sorted by id. Discovery runs once and is cached."""
        if self._projects is None:
            self._projects = self._discover()
        return list(self._projects)

    def hierarchy(self) -> list[str]:
        """Organisation (if known) and folder resources in scope."""
        self.projects()
        org = [self.org_resource] if self.org_resource else []
        return org + sorted(self._folders)

    def resolved_scope(self) -> GcpScope:
        """Discover once and detach the immutable scope from this API client."""
        return GcpScope(tuple(self.projects()), tuple(sorted(self._folders)))

    # -- discovery --------------------------------------------------------

    def _discover(self) -> list[Project]:
        found: dict[str, Project] = {}
        self._folders = []
        if self.project_targets:
            for project_id in self.project_targets:
                data = self.api.get_project(project_id)
                if data.get("state", ACTIVE) == ACTIVE:
                    project = self._project(data, self._ancestors_of(data.get("parent", "")))
                    found[project.id] = project
        elif self.folder_targets:
            for folder_id in self.folder_targets:
                folder = f"folders/{folder_id}"
                self._folders.append(folder)
                self._walk(folder, self._ancestors_of(folder)[1:], found)
        elif self.org_resource:
            self._walk(self.org_resource, (), found)
        return sorted((p for p in found.values() if not self._excluded(p.id)), key=lambda p: p.id)

    def _walk(
        self, parent: str, parent_ancestors: tuple[str, ...], found: dict[str, Project]
    ) -> None:
        ancestors = (parent, *parent_ancestors)
        for data in self.api.list_projects(parent):
            if data.get("state", ACTIVE) == ACTIVE:
                project = self._project(data, ancestors)
                found[project.id] = project
        for folder in self.api.list_folders(parent):
            if folder.get("state", ACTIVE) == ACTIVE:
                name = str(folder["name"])
                self._folders.append(name)
                self._walk(name, ancestors, found)

    def _ancestors_of(self, resource: str) -> tuple[str, ...]:
        """``resource`` followed by its ancestors, nearest first."""
        if not resource:
            return ()
        if resource.startswith("organizations/"):
            return (resource,)
        if resource not in self._ancestor_cache:
            parent = str(self.api.get_folder(resource).get("parent", ""))
            self._ancestor_cache[resource] = (resource, *self._ancestors_of(parent))
        return self._ancestor_cache[resource]

    @staticmethod
    def _project(data: Json, ancestors: tuple[str, ...]) -> Project:
        number = str(data.get("name", "")).removeprefix("projects/")
        return Project(id=str(data["projectId"]), number=number, ancestors=ancestors)

    def _excluded(self, project_id: str) -> bool:
        return any(fnmatch.fnmatchcase(project_id, pattern) for pattern in self.exclude_projects)


def _strip_prefix(value: str, prefix: str) -> str:
    return value.removeprefix(prefix)
