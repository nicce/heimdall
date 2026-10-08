"""GKE checks. Importing this package registers them."""

from secassess.providers.gke.checks import (
    auth,
    identity,
    network,
    nodes,
    observability,
    registry,
    secrets,
    security,
    supply_chain,
)

__all__ = [
    "auth",
    "identity",
    "network",
    "nodes",
    "observability",
    "registry",
    "secrets",
    "security",
    "supply_chain",
]
