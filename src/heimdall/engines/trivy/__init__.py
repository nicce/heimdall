"""Trivy-backed checks. Importing this package registers them."""

from heimdall.engines.trivy import checks

__all__ = ["checks"]
