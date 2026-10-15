"""Shared GitHub check helpers."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from functools import partial
from typing import Any, cast

from secassess.core import Check, CheckMetadata, Finding, Reference, ScanContext, register
from secassess.engines import NATIVE
from secassess.providers.github.environment import GithubEnvironment, GithubRepository
from secassess.providers.github.errors import (
    FeatureUnavailableError,
    GithubApiError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitedError,
)

PROVIDER = "github"
CIS_URL = "https://github.com/aquasecurity/chain-bench/blob/main/docs/CIS-Software-Supply-Chain-Security-Guide-v1.0.pdf"
GITHUB_URL = "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions"
SCORECARD_URL = "https://github.com/ossf/scorecard/blob/main/docs/checks.md"


def refs(*items: tuple[str, str, str | None, str | None]) -> tuple[Reference, ...]:
    return tuple(
        Reference(framework, control, version=version, url=url)
        for framework, control, version, url in items
    )


def cis(control: str) -> tuple[Reference, ...]:
    return refs(("CIS SSC", control, "1.0", CIS_URL))


def scorecard(name: str) -> tuple[Reference, ...]:
    return refs(("OpenSSF Scorecard", name, "5", SCORECARD_URL))


def github_guidance() -> tuple[Reference, ...]:
    return refs(("GitHub Actions hardening", "security", None, GITHUB_URL))


class GithubCheck(Check):
    def env(self, context: ScanContext) -> GithubEnvironment:
        return cast(GithubEnvironment, context.client("github"))

    def guarded(self, resource: str, evaluate: Callable[[], Finding]) -> Finding:
        try:
            return evaluate()
        except FeatureUnavailableError as exc:
            return self.skipped(resource, f"Feature unavailable: {exc}")
        except RateLimitedError as exc:
            return self.error(resource, str(exc))
        except (PermissionDeniedError, NotFoundError) as exc:
            return self.error(resource, f"GitHub permission or resource error: {exc}")
        except GithubApiError as exc:
            return self.error(resource, f"{type(exc).__name__}: {exc}")

    def per_org(
        self, context: ScanContext, evaluate: Callable[[GithubEnvironment], Finding]
    ) -> Iterator[Finding]:
        env = self.env(context)
        if not env.org:
            return
        resource = f"orgs/{env.org}"
        yield self.guarded(resource, partial(evaluate, env))

    def per_repo(
        self,
        context: ScanContext,
        evaluate: Callable[[GithubEnvironment, GithubRepository], Finding],
    ) -> Iterator[Finding]:
        env = self.env(context)
        try:
            repos = env.repositories()
        except GithubApiError as exc:
            yield self.error(
                f"orgs/{env.org}" if env.org else "github", f"{type(exc).__name__}: {exc}"
            )
            return
        for repo in repos:
            yield self.guarded(repo.resource, partial(evaluate, env, repo))


def field_check(  # noqa: PLR0913 - metadata fields are intentionally explicit
    *,
    check_id: str,
    title: str,
    description: str,
    scope: str,
    severity: Any,
    references: tuple[Reference, ...],
    remediation: str,
    runner: Callable[[GithubCheck, ScanContext], Iterator[Finding]],
    engine: str = NATIVE,
) -> type[GithubCheck]:
    cls = type(
        "".join(part.title() for part in check_id.split(".")),
        (GithubCheck,),
        {
            "metadata": CheckMetadata(
                id=check_id,
                title=title,
                description=description,
                provider=PROVIDER,
                scope=scope,
                severity=severity,
                references=references,
                remediation=remediation,
                engine=engine,
            ),
            "run": runner,
        },
    )
    register(cls)
    return cls
