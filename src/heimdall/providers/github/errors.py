"""Errors raised by the read-only GitHub API client."""

from __future__ import annotations


class GithubApiError(Exception):
    """Base GitHub API failure."""


class PermissionDeniedError(GithubApiError):
    """The token cannot access the requested resource."""


class NotFoundError(GithubApiError):
    """The requested resource does not exist."""


class RateLimitedError(GithubApiError):
    """The GitHub API rate limit is exhausted."""


class FeatureUnavailableError(GithubApiError):
    """The requested feature is disabled or unavailable on the plan."""
