"""Immutable result types for optional higher-level security analysis."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


def source_finding_ref(index: int) -> str:
    if index < 1:
        raise ValueError("source-finding indexes start at one")
    return f"F{index:05d}"


class SecurityAnalysisStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class AnalysisUncertainty(StrEnum):
    SUPPORTED = "supported"
    TENTATIVE = "tentative"
    INSUFFICIENT_EVIDENCE = "insufficient evidence"


class ChainRelation(StrEnum):
    EVIDENCE_BACKED = "evidence-backed"
    ASSUMPTION = "assumption"


@dataclass(frozen=True, slots=True)
class TechniqueMapping:
    technique_id: str
    name: str

    def to_dict(self) -> dict[str, str]:
        slug = self.technique_id.replace(".", "/")
        return {
            "id": self.technique_id,
            "name": self.name,
            "url": f"https://attack.mitre.org/techniques/{slug}/",
        }


@dataclass(frozen=True, slots=True)
class SecurityClaim:
    id: str
    title: str
    summary: str
    rationale: str
    uncertainty: AnalysisUncertainty
    source_refs: tuple[str, ...]
    technique: TechniqueMapping | None = None
    condition_id: str | None = None
    assumption: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": "hypothesis",
            "condition_id": self.condition_id,
            "title": self.title,
            "summary": self.summary,
            "rationale": self.rationale,
            "uncertainty": self.uncertainty.value,
            "source_refs": list(self.source_refs),
            "technique": self.technique.to_dict() if self.technique is not None else None,
            "assumption": self.assumption,
        }


@dataclass(frozen=True, slots=True)
class AttackChainStep:
    description: str
    source_refs: tuple[str, ...]
    technique: TechniqueMapping | None = None
    relation_from_previous: ChainRelation | None = None
    assumption: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "source_refs": list(self.source_refs),
            "technique": self.technique.to_dict() if self.technique is not None else None,
            "assumption": self.assumption,
            "relation_from_previous": (
                self.relation_from_previous.value if self.relation_from_previous else None
            ),
        }


@dataclass(frozen=True, slots=True)
class AttackChainHypothesis:
    id: str
    title: str
    rationale: str
    uncertainty: AnalysisUncertainty
    steps: tuple[AttackChainStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "rationale": self.rationale,
            "uncertainty": self.uncertainty.value,
            "status": "hypothesis",
            "steps": [step.to_dict() for step in self.steps],
        }


@dataclass(frozen=True, slots=True)
class CoverageNote:
    category: str
    description: str
    provider: str | None = None
    source_refs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "description": self.description,
            "provider": self.provider,
            "source_refs": list(self.source_refs),
        }


@dataclass(frozen=True, slots=True)
class SecurityAnalysisResult:
    status: SecurityAnalysisStatus
    model_id: str | None
    model_version: str | None
    prompt_version: str
    attack_version: str
    analyzer_version: str
    claims: tuple[SecurityClaim, ...] = ()
    attack_chains: tuple[AttackChainHypothesis, ...] = ()
    coverage_notes: tuple[CoverageNote, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "review_status": "unreviewed",
            "model": {
                "id": self.model_id,
                "version": self.model_version,
            }
            if self.model_id is not None
            else None,
            "prompt_version": self.prompt_version,
            "analyzer_version": self.analyzer_version,
            "attack_version": self.attack_version,
            "claims": [claim.to_dict() for claim in self.claims],
            "attack_chains": [chain.to_dict() for chain in self.attack_chains],
            "coverage_notes": [note.to_dict() for note in self.coverage_notes],
            "reason": self.reason,
        }
