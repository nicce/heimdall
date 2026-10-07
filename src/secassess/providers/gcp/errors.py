"""Errors raised by the GCP API layer. Free of third-party imports."""

from __future__ import annotations


class GcpApiError(Exception):
    """A GCP API call failed."""


class PermissionDeniedError(GcpApiError):
    """The caller lacks permission for the request (HTTP 403)."""


class ApiDisabledError(GcpApiError):
    """The API is disabled or has never been used in the project (HTTP 403)."""


class NotFoundError(GcpApiError):
    """The requested resource does not exist (HTTP 404)."""
