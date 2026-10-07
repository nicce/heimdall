"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from secassess import __version__
from secassess.core.registry import Registry, default_registry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secassess", description="Security assessment for GCP, GKE and GitHub."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    checks = subparsers.add_parser("checks", help="List registered checks")
    checks.add_argument(
        "--provider", action="append", help="Only list checks for this provider (repeatable)"
    )
    return parser


def _list_checks(registry: Registry, providers: list[str] | None) -> int:
    for check_cls in registry.select(providers=providers):
        meta = check_cls.metadata
        sys.stdout.write(f"{meta.id}\t{meta.severity.value}\t{meta.title}\n")
    return 0


def main(argv: Sequence[str] | None = None, registry: Registry | None = None) -> int:
    args = build_parser().parse_args(argv)
    registry = registry if registry is not None else default_registry
    if args.command == "checks":
        return _list_checks(registry, args.provider)
    return 2  # pragma: no cover - argparse enforces a known subcommand


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
