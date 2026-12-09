"""Command-line options and wiring shared by ``scan gke``, ``scan github`` and ``scan all``."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from typing import Any

from heimdall.core.models import Severity
from heimdall.engines import TRIVY
from heimdall.engines.trivy.checks import DEFAULT_MIN_VULN_SEVERITY
from heimdall.engines.trivy.runner import DEFAULT_TIMEOUT_SECONDS, TrivyEngine

# Options that only make sense when Trivy runs.
_CONTENT_OPTIONS = {
    "image": "--image",
    "scan_all_repos": "--scan-all-repos",
    "scan_licenses": "--scan-licenses",
    "ignore_unfixed": "--ignore-unfixed",
    "min_vuln_severity": "--min-vuln-severity",
    "trivy_path": "--trivy-path",
    "trivy_cache_dir": "--trivy-cache-dir",
    "trivy_offline": "--trivy-offline",
}


def add_arguments(parser: argparse.ArgumentParser, *, images: bool, repositories: bool) -> None:
    group = parser.add_argument_group("content scanning (Trivy)")
    if images:
        group.add_argument(
            "--image",
            action="append",
            default=[],
            metavar="IMAGE",
            help="Also scan this container image reference (repeatable)",
        )
    if repositories:
        group.add_argument(
            "--scan-all-repos",
            action="store_true",
            help="Scan the content of every repository in scope, not only --repo targets",
        )
        group.add_argument(
            "--scan-licenses",
            action="store_true",
            help="Also report dependency licenses in repository scans",
        )
    group.add_argument(
        "--min-vuln-severity",
        choices=[s.value for s in Severity],
        default=None,
        help=(
            "Lowest severity Trivy reports for images and repositories "
            f"(default: {DEFAULT_MIN_VULN_SEVERITY.value}); applies to every Trivy scanner there"
        ),
    )
    group.add_argument(
        "--ignore-unfixed",
        action="store_true",
        help="Ignore vulnerabilities that have no fixed version",
    )
    group.add_argument("--trivy-path", metavar="PATH", help="Trivy executable")
    group.add_argument("--trivy-cache-dir", metavar="DIR", help="Trivy cache directory")
    group.add_argument(
        "--trivy-offline",
        action="store_true",
        help="Do not update the vulnerability database (use a pre-populated cache)",
    )


def usage_error(args: argparse.Namespace, engines: list[str] | None) -> str | None:
    """An error message when content options are used while Trivy is not selected."""
    if engines is None or TRIVY in engines:
        return None
    for dest, flag in _CONTENT_OPTIONS.items():
        if getattr(args, dest, None):
            return f"{flag} requires the {TRIVY} engine (add --engine {TRIVY})"
    return None


def build_engine(
    args: argparse.Namespace, extra_env: Mapping[str, str] | None = None
) -> TrivyEngine:
    return TrivyEngine(
        getattr(args, "trivy_path", None),
        timeout=DEFAULT_TIMEOUT_SECONDS,
        cache_dir=getattr(args, "trivy_cache_dir", None),
        offline=bool(getattr(args, "trivy_offline", False)),
        extra_env=extra_env,
    )


def build_targets(args: argparse.Namespace) -> dict[str, Any]:
    minimum = getattr(args, "min_vuln_severity", None)
    return {
        "images": list(getattr(args, "image", ())),
        "scan_all_repos": bool(getattr(args, "scan_all_repos", False)),
        "scan_licenses": bool(getattr(args, "scan_licenses", False)),
        "min_vuln_severity": Severity(minimum) if minimum else DEFAULT_MIN_VULN_SEVERITY,
        "ignore_unfixed": bool(getattr(args, "ignore_unfixed", False)),
        "in_cluster": not getattr(args, "no_in_cluster", False),
        "explicit_repositories": list(getattr(args, "repo", ())),
    }
