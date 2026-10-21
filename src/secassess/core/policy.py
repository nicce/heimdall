"""Reference-scoped assessment and explicit, auditable manual decisions."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from secassess.core.check import CHECK_ID_PATTERN
from secassess.core.models import Assessment, Finding, Reference, Status
from secassess.core.runner import ScanResult, _sort_key

_ALIASES = {
    "iso27001": "iso27001",
    "cis-gcp": "cis gcp",
    "cis-gke": "cis gke",
    "cis-kubernetes": "cis kubernetes",
    "cis-github": "cis github",
}
_PROWLER_FRAMEWORK = re.compile(r"^(cis|iso27001)-(\d+(?:\.\d+)*)$", re.IGNORECASE)


class PolicyError(ValueError):
    """Invalid policy configuration or a decision on a non-reviewable finding."""


def _version(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.casefold()
    if re.fullmatch(r"\d+(?:\.\d+)*", value):
        parts = value.split(".")
        while len(parts) > 1 and parts[-1] == "0":
            parts.pop()
        return ".".join(parts)
    return value


def _reference_identity(ref: Reference, check_id: str) -> tuple[str, str | None]:
    framework = ref.framework.casefold()
    match = _PROWLER_FRAMEWORK.fullmatch(framework)
    if match:
        name, version = match.groups()
        if name == "cis":
            parts = check_id.split(".")
            if len(parts) >= 3 and parts[0] == "prowler":
                name = f"cis {parts[1]}"
        return name, ref.version or version
    return _ALIASES.get(framework, framework), ref.version


@dataclass(frozen=True, slots=True)
class ReferenceSelector:
    framework: str
    version: str | None = None
    controls: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _text(self.framework, "reference framework")
        if self.version is not None:
            _text(self.version, "reference version")
        for control in self.controls:
            _text(control, "reference control")

    def matches(self, ref: Reference, check_id: str) -> bool:
        framework = self.framework.casefold()
        if framework in _ALIASES:
            actual, version = _reference_identity(ref, check_id)
            same_framework = actual == _ALIASES[framework]
        else:
            same_framework = framework == ref.framework.casefold()
            match = _PROWLER_FRAMEWORK.fullmatch(ref.framework)
            version = ref.version or (match.group(2) if match else None)
        return (
            same_framework
            and (self.version is None or _version(self.version) == _version(version))
            and (not self.controls or ref.control_id in self.controls)
        )

    def describe(self) -> str:
        version = f" v{self.version}" if self.version else ""
        controls = f" controls {', '.join(self.controls)}" if self.controls else ""
        return f"{self.framework}{version}{controls}"


@dataclass(frozen=True, slots=True)
class ReviewDecision:
    check_id: str
    status: Status
    reason: str
    resource: str | None = None

    def __post_init__(self) -> None:
        if not CHECK_ID_PATTERN.fullmatch(self.check_id):
            raise PolicyError("decision check_id must be an exact namespaced check ID")
        if self.status not in (Status.PASS, Status.FAIL):
            raise PolicyError("decision status must be PASS or FAIL")
        _text(self.reason, "decision reason")
        if self.resource is not None:
            _text(self.resource, "decision resource")


@dataclass(frozen=True, slots=True)
class AssessmentPolicy:
    references: tuple[ReferenceSelector, ...]
    decisions: tuple[ReviewDecision, ...] = ()

    def __post_init__(self) -> None:
        if not self.references:
            raise PolicyError("policy requires at least one [[references]] selector")
        targets = [(d.check_id, d.resource) for d in self.decisions]
        if len(set(targets)) != len(targets):
            raise PolicyError("duplicate decision target (check_id, resource)")


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise PolicyError(f"{label} must be a nonblank string without surrounding whitespace")
    return value


def _table(value: object, allowed: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PolicyError(f"{label} must be a table")
    unknown = set(value) - allowed
    if unknown:
        raise PolicyError(f"unknown {label} keys: {', '.join(sorted(unknown))}")
    return value


def _entries(value: object, label: str) -> list[object]:
    if not isinstance(value, list):
        raise PolicyError(f"{label} must be an array of tables")
    return value


def _selector(value: object) -> ReferenceSelector:
    entry = _table(value, {"framework", "version", "controls"}, "reference")
    controls = entry.get("controls", [])
    if not isinstance(controls, list) or ("controls" in entry and not controls):
        raise PolicyError("reference controls must be a nonempty array of strings when specified")
    return ReferenceSelector(
        framework=_text(entry.get("framework"), "reference framework"),
        version=_text(entry["version"], "reference version") if "version" in entry else None,
        controls=tuple(_text(control, "reference control") for control in controls),
    )


def _decision(value: object) -> ReviewDecision:
    entry = _table(value, {"check_id", "resource", "status", "reason"}, "decision")
    status = entry.get("status")
    if status not in ("PASS", "FAIL"):
        raise PolicyError("decision status must be PASS or FAIL")
    return ReviewDecision(
        check_id=_text(entry.get("check_id"), "decision check_id"),
        status=Status(status),
        reason=_text(entry.get("reason"), "decision reason"),
        resource=_text(entry["resource"], "decision resource") if "resource" in entry else None,
    )


def load_policy(path: Path) -> AssessmentPolicy:
    """Load a strict TOML policy. File and TOML errors remain explicit to callers."""
    with path.open("rb") as stream:
        data = _table(tomllib.load(stream), {"references", "decisions"}, "policy")
    return AssessmentPolicy(
        references=tuple(_selector(v) for v in _entries(data.get("references", []), "references")),
        decisions=tuple(_decision(v) for v in _entries(data.get("decisions", []), "decisions")),
    )


def _assess(
    finding: Finding,
    selectors: tuple[ReferenceSelector, ...],
    decisions: dict[tuple[str, str | None], ReviewDecision],
) -> Finding:
    original = finding.assessment.original_status if finding.assessment else finding.status
    selected = next(
        (
            selector
            for selector in selectors
            if any(selector.matches(ref, finding.check_id) for ref in finding.references)
        ),
        None,
    )
    effective = original
    if original in (Status.ERROR, Status.SKIPPED):
        source, reason = (
            "execution",
            "Execution outcome retained; not eligible for manual decisions.",
        )
    elif original is Status.MANUAL:
        source, reason = "manual", "Scanner requires manual inspection."
    elif selected is not None:
        source, reason = "reference", f"Matched assessment scope: {selected.describe()}."
    else:
        effective = Status.MANUAL
        source, reason = (
            "unmatched",
            "No reference matches the assessment scope; manual review required.",
        )
    decision = decisions.get((finding.check_id, finding.resource)) or decisions.get(
        (finding.check_id, None)
    )
    if decision is not None:
        if effective is not Status.MANUAL:
            raise PolicyError(
                f"decision for {finding.check_id} on {finding.resource!r} cannot override "
                f"{effective.value}; only pending MANUAL findings may be reviewed"
            )
        effective, source, reason = decision.status, "decision", decision.reason
    return replace(
        finding,
        status=effective,
        assessment=Assessment(original_status=original, source=source, reason=reason),
    )


def apply_policy(result: ScanResult, policy: AssessmentPolicy) -> ScanResult:
    """Evaluate normalized findings without mutating the scan or losing scanner outcomes."""
    decisions = {(d.check_id, d.resource): d for d in policy.decisions}
    findings = [_assess(finding, policy.references, decisions) for finding in result.findings]
    return replace(result, findings=tuple(sorted(findings, key=_sort_key)))
