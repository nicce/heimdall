"""Run Prowler IaC and enforce a high/critical finding threshold."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def evaluate_report(path: Path, exit_code: int) -> int:
    if exit_code not in (0, 3):
        raise ValueError(f"Prowler exited with unexpected status {exit_code}")
    try:
        findings = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read Prowler report: {exc}") from exc
    if not isinstance(findings, list) or not findings:
        raise ValueError("Prowler report must contain a non-empty findings array")

    failed = 0
    blocking = 0
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Invalid Prowler finding")
        status = finding.get("status_code")
        severity = finding.get("severity")
        if status not in ("PASS", "FAIL") or severity not in (
            "Informational",
            "Low",
            "Medium",
            "High",
            "Critical",
        ):
            raise ValueError(
                f"Invalid Prowler finding status or severity: {status!r}, {severity!r}"
            )
        if status == "FAIL":
            failed += 1
            info = finding.get("finding_info")
            if not isinstance(info, dict) or not isinstance(info.get("title"), str):
                raise ValueError("Invalid Prowler finding information")
            analytic = info.get("analytic")
            if not isinstance(analytic, dict) or not isinstance(analytic.get("uid"), str):
                raise ValueError("Invalid Prowler finding rule")
            print(f"{severity}: {info['title']} ({analytic['uid']})")
            if severity in ("High", "Critical"):
                blocking += 1
    if (exit_code == 3) != (failed > 0):
        raise ValueError("Prowler exit status does not match the report")
    print(f"Prowler: {failed} failed finding(s), {blocking} high/critical")
    return 1 if blocking else 0


def main() -> int:
    executable = shutil.which("prowler")
    if executable is None:
        print("Prowler IaC gate error: prowler executable not found", file=sys.stderr)
        return 1
    with TemporaryDirectory(prefix="prowler-iac-") as directory:
        result = subprocess.run(  # noqa: S603 - fixed scanner arguments, no shell
            [
                executable,
                "iac",
                "--scan-path",
                ".",
                "--scanners",
                "misconfig",
                "--exclude-path",
                ".venv",
                ".git",
                ".reports",
                "--output-directory",
                directory,
                "--output-filename",
                "results",
                "--output-formats",
                "json-ocsf",
                "--no-banner",
                "--no-color",
            ],
            check=False,
        )
        try:
            return evaluate_report(Path(directory) / "results.ocsf.json", result.returncode)
        except ValueError as exc:
            print(f"Prowler IaC gate error: {exc}", file=sys.stderr)
            return 1


if __name__ == "__main__":
    sys.exit(main())
