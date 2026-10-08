"""GitHub checks. Importing this package registers them."""

from secassess.providers.github.checks import branch, org, repo

__all__ = ["branch", "org", "repo"]
