"""GitHub checks. Importing this package registers them."""

from secassess.providers.github.checks import actions, branch, org, repo

__all__ = ["actions", "branch", "org", "repo"]
