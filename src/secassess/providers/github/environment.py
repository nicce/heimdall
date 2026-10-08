"""GitHub scan scope and cached discovery."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from fnmatch import fnmatch

from secassess.providers.github.api import GithubApi, Json


@dataclass(frozen=True, slots=True)
class GithubRepository:
    owner: str
    name: str
    data: Json

    @property
    def resource(self) -> str:
        return f"repos/{self.owner}/{self.name}"

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    @property
    def default_branch(self) -> str:
        return str(self.data.get("default_branch") or "")


@dataclass(frozen=True, slots=True)
class GithubWorkflow:
    repository: GithubRepository
    path: str
    content: str

    @property
    def resource(self) -> str:
        return f"{self.repository.resource}/{self.path}"


class GithubEnvironment:
    def __init__(  # noqa: PLR0913 - scan scope options are part of the public API
        self,
        api: GithubApi,
        *,
        org: str | None = None,
        repositories: list[str] | None = None,
        exclude_repos: list[str] | None = None,
        include_archived: bool = False,
        include_forks: bool = False,
    ) -> None:
        self.api = api
        self.org = org
        self.repository_targets = tuple(dict.fromkeys(repositories or ()))
        self.exclude_repos = tuple(exclude_repos or ())
        self.include_archived = include_archived
        self.include_forks = include_forks
        self._repos: tuple[GithubRepository, ...] | None = None
        self._workflows: dict[str, tuple[GithubWorkflow, ...]] = {}

    def repositories(self) -> list[GithubRepository]:
        if self._repos is None:
            raw: list[Json] = []
            if self.org:
                raw.extend(self.api.list_org_repos(self.org))
            for target in self.repository_targets:
                owner, name = target.split("/", 1)
                if not any(str(item.get("full_name")) == target for item in raw):
                    raw.append(self.api.get_repo(owner, name))
            repos = []
            for data in raw:
                full_name = str(data.get("full_name") or "")
                if "/" not in full_name:
                    continue
                if self.repository_targets and full_name not in self.repository_targets:
                    continue
                if not self.include_archived and data.get("archived") is True:
                    continue
                if not self.include_forks and data.get("fork") is True:
                    continue
                if any(fnmatch(full_name, pattern) for pattern in self.exclude_repos):
                    continue
                owner, name = full_name.split("/", 1)
                repos.append(GithubRepository(owner, name, data))
            self._repos = tuple(
                sorted({repo.full_name: repo for repo in repos}.values(), key=lambda r: r.full_name)
            )
        return list(self._repos)

    def unknown_targets(self) -> set[str]:
        return set(self.repository_targets) - {repo.full_name for repo in self.repositories()}

    def workflows(self, repo: GithubRepository) -> list[GithubWorkflow]:
        cached = self._workflows.get(repo.full_name)
        if cached is not None:
            return list(cached)
        workflows: list[GithubWorkflow] = []
        entries = self.api.list_workflow_files(repo.owner, repo.name, repo.default_branch or None)
        for entry in entries:
            path = str(entry.get("path") or "")
            if not path.endswith((".yml", ".yaml")) or entry.get("type") != "file":
                continue
            data = self.api.get_workflow_file(
                repo.owner, repo.name, path, repo.default_branch or None
            )
            encoded = data.get("content")
            if not isinstance(encoded, str):
                raise ValueError(f"Workflow file {path} has no content")
            try:
                content = base64.b64decode(encoded, validate=False).decode("utf-8")
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(f"Workflow file {path} is not valid UTF-8") from exc
            workflows.append(GithubWorkflow(repo, path, content))
        self._workflows[repo.full_name] = tuple(workflows)
        return list(workflows)
