"""Run synthetic cases against a local model for manual review."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from heimdall.core.models import Finding, Severity, Status
from heimdall.core.runner import Assessment, ProviderRun, ScanResult
from heimdall.security_analysis import analyze_result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True, help="Local chat-completions endpoint")
    parser.add_argument("--model", required=True, help="Local model name")
    args = parser.parse_args()
    path = Path(__file__).parent / "fixtures" / "security-analysis-reference-v1.json"
    reference = json.loads(path.read_text(encoding="utf-8"))
    now = datetime.now(UTC)
    for case in reference["cases"]:
        findings = [
            Finding(
                check_id=item["check_id"],
                status=Status(item["status"]),
                severity=Severity.HIGH,
                resource=item["resource"],
                message=item["message"],
                provider="github",
            )
            for item in case["findings"]
        ]
        result = ScanResult(
            started_at=now,
            finished_at=now,
            findings=findings,
            assessment=Assessment(
                providers=[ProviderRun(provider="github", state="completed")],
                completeness="complete",
            ),
        )
        analysis = analyze_result(result, args.endpoint, args.model)
        print(
            json.dumps(
                {
                    "reference_version": reference["version"],
                    "case": case["id"],
                    "review_criteria": case["review"],
                    "analysis": analysis.to_dict(),
                },
                indent=2,
            ),
            flush=True,
        )


if __name__ == "__main__":
    main()
