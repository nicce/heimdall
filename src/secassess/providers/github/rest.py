"""Small, read-only GitHub REST client using the standard library."""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from secassess.providers.github.api import GithubApi, Json
from secassess.providers.github.errors import (
    FeatureUnavailableError,
    GithubApiError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitedError,
)


def _github_ssl_context() -> ssl.SSLContext:
    try:
        import certifi  # noqa: PLC0415 - optional github extra
    except ImportError:
        return ssl.create_default_context()
    return ssl.create_default_context(cafile=certifi.where())


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(  # noqa: PLR0913, PLR0917 - urllib callback signature
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> urllib.request.Request | None:
        if urllib.parse.urlparse(newurl).hostname != urllib.parse.urlparse(req.full_url).hostname:
            headers = {
                key: value for key, value in req.header_items() if key.lower() != "authorization"
            }
            return urllib.request.Request(  # noqa: S310 - redirect host is validated
                newurl, headers=headers, method="GET"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class RestGithubApi(GithubApi):
    """GitHub API client that issues GET requests only."""

    def __init__(self, token: str, *, api_url: str = "https://api.github.com") -> None:
        if not token:
            raise ValueError("GitHub token must not be empty")
        parsed = urllib.parse.urlparse(api_url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError("GitHub API URL must use HTTPS")
        self._token = token
        self._base = api_url.rstrip("/")
        self._opener = urllib.request.build_opener(
            _SafeRedirect, urllib.request.HTTPSHandler(context=_github_ssl_context())
        )

    def _get(self, path: str) -> tuple[Json, dict[str, str]]:
        url = path if path.startswith("https://") else f"{self._base}/{path.lstrip('/')}"
        if urllib.parse.urlparse(url).hostname != urllib.parse.urlparse(self._base).hostname:
            raise ValueError("GitHub API URL must use the configured API host")
        request = urllib.request.Request(  # noqa: S310 - base URL is HTTPS-validated
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": "Bearer " + self._token,
                "X-GitHub-Api-Version": "2022-11-28",
            },
            method="GET",
        )
        try:
            with self._opener.open(request) as response:
                payload = json.load(response)
                return (payload if isinstance(payload, dict) else {"items": payload}), {
                    str(k).lower(): str(v) for k, v in response.headers.items()
                }
        except urllib.error.HTTPError as exc:
            headers = {str(k).lower(): str(v) for k, v in exc.headers.items()}
            if exc.code == 404:
                raise NotFoundError("GitHub resource was not found") from exc
            if exc.code in (403, 429):
                remaining = headers.get("x-ratelimit-remaining")
                if exc.code == 429 or remaining == "0":
                    reset = headers.get("x-ratelimit-reset", "unknown")
                    raise RateLimitedError(
                        f"GitHub API rate limit exhausted; reset={reset}"
                    ) from exc
                raise PermissionDeniedError("GitHub token lacks required read permission") from exc
            if exc.code in (401,):
                raise PermissionDeniedError("GitHub token was rejected") from exc
            if exc.code in (451,):
                raise FeatureUnavailableError("GitHub feature is unavailable") from exc
            raise GithubApiError(f"GitHub API returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise GithubApiError(f"GitHub API transport failed: {exc}") from exc

    def _list(self, path: str) -> list[Json]:
        items: list[Json] = []
        next_url: str | None = path
        seen: set[str] = set()
        for _ in range(100):
            if next_url is None or next_url in seen:
                break
            seen.add(next_url)
            payload, headers = self._get(next_url)
            page = payload.get("items", payload.get("repositories", payload.get("members", [])))
            if isinstance(page, list):
                items.extend(item for item in page if isinstance(item, dict))
            next_url = self._next_link(headers.get("link", ""))
        return items

    @staticmethod
    def _next_link(link_header: str) -> str | None:
        for link in link_header.split(","):
            target, _, relation = link.partition(";")
            if 'rel="next"' in relation:
                return target.strip().strip("<>")
        return None

    def get_org(self, org: str) -> Json:
        return self._get(f"/orgs/{urllib.parse.quote(org)}")[0]

    def list_org_repos(self, org: str) -> list[Json]:
        return self._list(f"/orgs/{urllib.parse.quote(org)}/repos?per_page=100&type=all")

    def get_repo(self, owner: str, repo: str) -> Json:
        return self._get(f"/repos/{urllib.parse.quote(owner)}/{urllib.parse.quote(repo)}")[0]

    def list_org_members(self, org: str, role: str = "admin") -> list[Json]:
        return self._list(f"/orgs/{urllib.parse.quote(org)}/members?role={role}&per_page=100")

    def get_branch_protection(self, owner: str, repo: str, branch: str) -> Json:
        return self._get(f"/repos/{owner}/{repo}/branches/{urllib.parse.quote(branch)}/protection")[
            0
        ]

    def get_branch_rules(self, owner: str, repo: str, branch: str) -> list[Json]:
        payload, _ = self._get(f"/repos/{owner}/{repo}/rules/branches/{urllib.parse.quote(branch)}")
        rules = payload.get("rules", [])
        return [rule for rule in rules if isinstance(rule, dict)] if isinstance(rules, list) else []

    def list_rulesets(self, owner: str, repo: str) -> list[Json]:
        return self._list(f"/repos/{owner}/{repo}/rulesets?includes_parents=true&per_page=100")

    def get_content(self, owner: str, repo: str, path: str, ref: str | None = None) -> Json:
        query = f"?ref={urllib.parse.quote(ref)}" if ref else ""
        return self._get(f"/repos/{owner}/{repo}/contents/{path}{query}")[0]

    def list_workflow_files(self, owner: str, repo: str, ref: str | None = None) -> list[Json]:
        query = f"?ref={urllib.parse.quote(ref)}" if ref else ""
        payload, _ = self._get(f"/repos/{owner}/{repo}/contents/.github/workflows{query}")
        entries = payload.get("items", [])
        return [entry for entry in entries if isinstance(entry, dict)]

    def get_workflow_file(self, owner: str, repo: str, path: str, ref: str | None = None) -> Json:
        return self.get_content(owner, repo, path, ref)

    def get_actions_permissions(self, owner: str, repo: str) -> Json:
        return self._get(f"/repos/{owner}/{repo}/actions/permissions")[0]

    def get_actions_workflow_permissions(self, owner: str, repo: str) -> Json:
        return self._get(f"/repos/{owner}/{repo}/actions/permissions/workflow")[0]

    def get_org_actions_permissions(self, org: str) -> Json:
        return self._get(f"/orgs/{org}/actions/permissions")[0]

    def get_org_actions_workflow_permissions(self, org: str) -> Json:
        return self._get(f"/orgs/{org}/actions/permissions/workflow")[0]

    def get_org_members(self, org: str) -> list[Json]:
        return self._list(f"/orgs/{org}/members?per_page=100")

    def list_repo_collaborators(
        self, owner: str, repo: str, permission: str = "admin"
    ) -> list[Json]:
        return self._list(
            f"/repos/{owner}/{repo}/collaborators?permission={permission}&per_page=100"
        )

    def get_code_scanning_default_setup(self, owner: str, repo: str) -> Json:
        return self._get(f"/repos/{owner}/{repo}/code-scanning/default-setup")[0]

    def get_vulnerability_alerts(self, owner: str, repo: str) -> bool:
        try:
            self._get(f"/repos/{owner}/{repo}/vulnerability-alerts")
        except NotFoundError:
            return False
        return True

    def get_community_profile(self, owner: str, repo: str) -> Json:
        return self._get(f"/repos/{owner}/{repo}/community/profile")[0]


def token_from_environment() -> str | None:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
