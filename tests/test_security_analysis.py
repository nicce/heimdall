from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from heimdall.core.models import REDACTED, Assessment, Status
from heimdall.core.runner import Assessment as ExecutionAssessment
from heimdall.core.runner import ProviderRun, ScanResult
from heimdall.core.security_analysis import SecurityAnalysisStatus
from heimdall.security_analysis import analyze_result


def _condition(refs: list[str] | None = None) -> dict[str, Any]:
    return {
        "condition": "public_exposure",
        "summary": "A service may be publicly exposed.",
        "rationale": "The finding reports internet access.",
        "source_refs": refs if refs is not None else ["F00001"],
        "technique_id": "T1190",
        "assumption": "An exploitable vulnerability has not been established.",
    }


def _chain() -> dict[str, Any]:
    return {
        "title": "Potential service-to-identity sequence",
        "rationale": "The connection between the two findings is not established.",
        "first_step": {
            "description": "A public-facing application could be exploited.",
            "source_refs": ["F00001"],
            "technique_id": "T1190",
            "assumption": "The application has an exploitable vulnerability.",
        },
        "following_steps": [
            {
                "description": "A privileged account could be used.",
                "source_refs": ["F00002"],
                "technique_id": "T1078",
                "assumption": "An attacker could access the account.",
            }
        ],
    }


def _model_output() -> dict[str, Any]:
    return {
        "claims": [_condition()],
        "attack_chains": [_chain()],
    }


def _response(output: dict[str, Any]) -> dict[str, Any]:
    return {
        "model": "local-model-v1",
        "choices": [{"message": {"content": json.dumps(output)}}],
    }


def test_analyze_result_uses_local_model_and_validates_references(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-02, REQ-0021-04, REQ-0021-11, REQ-0021-17."""
    seen: dict[str, Any] = {}
    original_findings = tuple(sample_result.findings)

    def post_json(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        seen["endpoint"] = endpoint
        seen["payload"] = payload
        return _response(_model_output())

    monkeypatch.setattr("heimdall.security_analysis._post_json", post_json)
    analysis = analyze_result(
        sample_result,
        "http://127.0.0.1:1234/v1/chat/completions",
        "local-model",
    )

    assert analysis.status is SecurityAnalysisStatus.COMPLETE
    assert (analysis.model_id, analysis.model_version) == ("local-model", "local-model-v1")
    assert analysis.analyzer_version == "5"
    assert analysis.attack_version == "20.1"
    assert analysis.coverage_notes[0].category == "coverage_unavailable"
    assert analysis.claims[0].source_refs == ("F00001",)
    assert analysis.claims[0].technique is not None
    assert analysis.claims[0].technique.technique_id == "T1190"
    assert (analysis.claims[0].condition_id, analysis.claims[0].uncertainty.value) == (
        "public_exposure",
        "tentative",
    )
    assert analysis.claims[0].assumption is not None
    assert "exploitable vulnerability" in analysis.claims[0].assumption
    assert "Model:" not in analysis.claims[0].assumption
    assert analysis.claims[0].to_dict()["status"] == "hypothesis"
    assert analysis.attack_chains[0].to_dict()["status"] == "hypothesis"
    steps = analysis.attack_chains[0].to_dict()["steps"]
    assert steps[0]["relation_from_previous"] is None
    assert steps[1]["relation_from_previous"] == "assumption"
    assert [step["technique"]["id"] for step in steps] == ["T1190", "T1078"]
    assert steps[1]["assumption"] == "An attacker could access the account."
    assert seen["endpoint"] == "http://127.0.0.1:1234/v1/chat/completions"
    response_format = seen["payload"]["response_format"]
    assert response_format["type"] == "json_schema"
    response_schema = response_format["json_schema"]["schema"]
    assert response_schema["additionalProperties"] is False
    assert set(response_schema["required"]) == {"claims", "attack_chains"}
    claim_properties = response_schema["properties"]["claims"]["items"]["properties"]
    claim_schema = claim_properties["source_refs"]
    chain_properties = response_schema["properties"]["attack_chains"]["items"]["properties"]
    chain_schema = chain_properties["first_step"]["properties"]["source_refs"]
    request_findings = json.loads(seen["payload"]["messages"][1]["content"])["findings"]
    for schema in (claim_schema, chain_schema):
        assert schema["items"]["enum"] == [finding["source_ref"] for finding in request_findings]
        assert schema["uniqueItems"] is True
    assert "T1078" in claim_properties["technique_id"]["enum"]
    assert "T1190" in chain_properties["first_step"]["properties"]["technique_id"]["enum"]
    assert request_findings[0]["source_ref"] == "F00001"
    assert request_findings[0]["evidence"]["token"] == REDACTED
    system_prompt = " ".join(seen["payload"]["messages"][0]["content"].lower().split())
    assert "unreviewed hypotheses" in system_prompt
    request_conditions = json.loads(seen["payload"]["messages"][1]["content"])["conditions"]
    assert request_conditions["public_exposure"]["techniques"]["T1190"]["name"] == (
        "Exploit Public-Facing Application"
    )
    assert json.loads(seen["payload"]["messages"][1]["content"])["coverage_incomplete"] is True
    assert tuple(sample_result.findings) == original_findings


def test_source_reference_schema_is_isolated_per_scan(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-04: allowed references come from the current scan, not earlier scans."""
    seen: list[list[str]] = []

    def post_json(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        schema = payload["response_format"]["json_schema"]["schema"]
        refs = schema["properties"]["claims"]["items"]["properties"]["source_refs"]
        seen.append(refs["items"]["enum"])
        return _response({"claims": [], "attack_chains": []})

    monkeypatch.setattr("heimdall.security_analysis._post_json", post_json)
    for findings in (sample_result.findings[:1], sample_result.findings[:2]):
        result = replace(sample_result, findings=findings)
        analysis = analyze_result(result, "http://localhost:1234/chat", "local-model")
        assert analysis.status is SecurityAnalysisStatus.COMPLETE

    assert seen == [["F00001"], ["F00001", "F00002"]]


def test_pass_findings_are_excluded_without_renumbering_sources(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-16, REQ-0021-17: eligible statuses retain their scan references."""
    findings = tuple(
        replace(sample_result.findings[0], status=status, resource=f"synthetic-{index}")
        for index, status in enumerate(Status, start=1)
    )
    findings = (
        replace(findings[0], assessment=Assessment(Status.FAIL, "decision", "Accepted")),
        replace(findings[1], assessment=Assessment(Status.PASS, "decision", "Rejected")),
        *findings[2:],
    )
    result = replace(sample_result, findings=findings)
    seen: dict[str, Any] = {}

    def post_json(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        seen.update(payload)
        return _response({"claims": [], "attack_chains": []})

    monkeypatch.setattr("heimdall.security_analysis._post_json", post_json)
    analysis = analyze_result(result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.COMPLETE
    inputs = json.loads(seen["messages"][1]["content"])["findings"]
    assert [finding["source_ref"] for finding in inputs] == [
        "F00002",
        "F00003",
        "F00006",
    ]
    assert [finding["status"] for finding in inputs] == [
        "FAIL",
        "WARN",
        "MANUAL",
    ]
    assert inputs[0]["original_status"] == "PASS"
    schema = seen["response_format"]["json_schema"]["schema"]
    allowed = schema["properties"]["claims"]["items"]["properties"]["source_refs"]
    allowed = allowed["items"]["enum"]
    assert allowed == ["F00002", "F00003", "F00006"]
    assert result.findings == findings


def test_pass_finding_reference_is_rejected(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-16: a model cannot use an excluded PASS as supporting evidence."""
    result = replace(
        sample_result,
        findings=(
            replace(sample_result.findings[0], status=Status.PASS),
            replace(sample_result.findings[1], status=Status.FAIL),
        ),
    )
    output = _model_output()
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response(output),
    )

    analysis = analyze_result(result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.ERROR
    assert "unknown source finding" in analysis.reason
    assert not analysis.claims


@pytest.mark.parametrize("status", [Status.ERROR, Status.SKIPPED])
@pytest.mark.parametrize("location", ["claim", "chain"])
def test_coverage_gap_cannot_support_a_derived_record(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch, status: Status, location: str
) -> None:
    """REQ-0021-17: gaps may be input context but cannot support claims or steps."""
    result = replace(
        sample_result,
        findings=(
            replace(sample_result.findings[0], status=Status.FAIL),
            replace(sample_result.findings[1], status=status),
        ),
    )
    output = {"claims": [_condition(["F00002"])], "attack_chains": []}
    if location == "chain":
        output = {"claims": [], "attack_chains": [_chain()]}
    seen: dict[str, Any] = {}

    def post_json(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        seen.update(json.loads(payload["messages"][1]["content"]))
        return _response(output)

    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        post_json,
    )

    analysis = analyze_result(result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.ERROR
    assert not analysis.claims
    assert not analysis.attack_chains
    assert any(note.category == f"check_{status.value.lower()}" for note in analysis.coverage_notes)
    assert [finding["source_ref"] for finding in seen["findings"]] == ["F00001"]
    assert seen["coverage_incomplete"] is True
    assert "coverage_notes" not in seen


def test_only_coverage_gaps_skip_model(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-17: coverage gaps alone are not eligible model evidence."""
    findings = (
        replace(sample_result.findings[0], status=Status.ERROR),
        replace(sample_result.findings[1], status=Status.SKIPPED),
    )
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda *_: pytest.fail("coverage gaps alone must not issue a request"),
    )

    analysis = analyze_result(
        replace(sample_result, findings=findings), "http://localhost:1234/chat", "local-model"
    )

    assert analysis.status is SecurityAnalysisStatus.COMPLETE
    assert "ERROR and SKIPPED are coverage gaps" in analysis.reason
    assert {note.category for note in analysis.coverage_notes} >= {"check_error", "check_skipped"}


@pytest.mark.parametrize("has_pass", [False, True])
def test_no_eligible_findings_skips_the_model(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch, has_pass: bool
) -> None:
    """REQ-0021-16: an empty or all-PASS scan does not call the model."""
    findings = (replace(sample_result.findings[0], status=Status.PASS),) if has_pass else ()
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda *_: pytest.fail("no eligible findings must not issue a request"),
    )

    analysis = analyze_result(
        replace(sample_result, findings=findings), "http://localhost:1234/chat", "local-model"
    )

    assert analysis.status is SecurityAnalysisStatus.COMPLETE
    assert analysis.reason == "No non-PASS source findings were available for analysis."
    assert analysis.model_version is None
    assert analysis.analyzer_version == "5"
    assert not analysis.claims


@pytest.mark.parametrize("invalid", ["duplicate", "too_short", "unknown_reference", "free_text"])
def test_invalid_attack_chain_step_is_rejected(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch, invalid: str
) -> None:
    """REQ-0021-04, REQ-0021-13, REQ-0021-17: reject invalid selections."""
    output = _model_output()
    if invalid == "duplicate":
        output["attack_chains"][0]["first_step"]["source_refs"] = ["F00001", "F00001"]
    elif invalid == "too_short":
        output["attack_chains"][0]["following_steps"] = []
    elif invalid == "free_text":
        output["attack_chains"][0] = {"title": "An unverified model assertion"}
    else:
        output["attack_chains"][0]["first_step"]["source_refs"] = ["F99999"]
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response(output),
    )

    analysis = analyze_result(sample_result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.ERROR
    assert not analysis.attack_chains


def test_invalid_source_reference_is_reported_without_claims(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-04, 13."""
    output = _model_output()
    output["claims"][0]["source_refs"] = ["F99999"]
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response(output),
    )

    analysis = analyze_result(sample_result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.ERROR
    assert "unknown source finding" in analysis.reason
    assert analysis.claims == ()
    assert analysis.attack_chains == ()


@pytest.mark.parametrize(
    ("condition", "technique"),
    [
        ("unknown", "T1190"),
        ("public_exposure", "T9999"),
    ],
)
def test_invalid_condition_technique_combinations_are_rejected(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch, condition: str, technique: str
) -> None:
    """REQ-0021-17: unknown conditions and ATT&CK IDs are rejected."""
    output = _model_output()
    output["claims"][0]["condition"] = condition
    output["claims"][0]["technique_id"] = technique
    output["attack_chains"] = []
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response(output),
    )

    analysis = analyze_result(sample_result, "http://127.0.0.1:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.ERROR
    assert not analysis.claims
    assert not analysis.attack_chains


def test_invalid_mapping_preserves_other_hypotheses_as_partial(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-13, REQ-0021-17: reject unknown IDs without losing valid results."""
    invalid_claim = _condition(["F00002"])
    invalid_claim["technique_id"] = "T9999"
    output = {"claims": [_condition(), invalid_claim], "attack_chains": []}
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response(output),
    )

    analysis = analyze_result(sample_result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.PARTIAL
    assert len(analysis.claims) == 1
    assert analysis.claims[0].technique is not None
    assert analysis.claims[0].technique.technique_id == "T1190"
    assert analysis.claims[0].source_refs == ("F00001",)
    assert "1 model-proposed condition(s) or chain(s) omitted" in analysis.reason
    assert analysis.to_dict()["status"] == "partial"


def test_condition_can_reference_multiple_findings_without_a_mapping(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-17: a condition may connect findings without forcing a technique."""
    claim = _condition(["F00001", "F00002"])
    claim["condition"] = "other"
    claim["technique_id"] = None
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response({"claims": [claim], "attack_chains": []}),
    )

    analysis = analyze_result(sample_result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.COMPLETE
    assert analysis.claims[0].source_refs == ("F00001", "F00002")
    assert analysis.claims[0].technique is None


def test_category_examples_are_not_a_mapping_restriction(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-17: any known ATT&CK ID may be proposed for a condition."""
    output = _model_output()
    output["claims"][0]["technique_id"] = "T1078"
    output["claims"][0]["assumption"] = "A usable account is obtained."
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response(output),
    )

    analysis = analyze_result(sample_result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.COMPLETE
    assert analysis.claims[0].technique is not None
    assert analysis.claims[0].technique.technique_id == "T1078"
    assert analysis.claims[0].assumption == "A usable account is obtained."


def test_one_finding_can_support_multiple_chain_steps(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-17: one finding can support several technique hypotheses."""
    output = _model_output()
    output["attack_chains"][0]["following_steps"][0]["source_refs"] = ["F00001"]
    schemas: list[dict[str, Any]] = []

    def post_json(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        schemas.append(payload["response_format"]["json_schema"]["schema"])
        return _response(output)

    monkeypatch.setattr("heimdall.security_analysis._post_json", post_json)
    result = replace(sample_result, findings=(sample_result.findings[0],))
    analysis = analyze_result(result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.COMPLETE
    assert len(analysis.attack_chains) == 1
    assert all(step.source_refs == ("F00001",) for step in analysis.attack_chains[0].steps)
    chain_schema = schemas[0]["properties"]["attack_chains"]["items"]["properties"]
    assert chain_schema["following_steps"]["minItems"] == 1
    step_refs = chain_schema["following_steps"]["items"]["properties"]["source_refs"]
    assert step_refs["items"]["enum"] == ["F00001"]
    assert step_refs["maxItems"] == 1


def test_chain_steps_can_reference_multiple_findings_and_multiple_chains(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-17: findings can support multiple techniques and chains."""
    first_chain = _chain()
    first_chain["first_step"]["source_refs"] = ["F00001", "F00002"]
    second_chain = _chain()
    second_chain["first_step"]["technique_id"] = "T1078"
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response(
            {"claims": [], "attack_chains": [first_chain, second_chain]}
        ),
    )

    analysis = analyze_result(sample_result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.COMPLETE
    assert len(analysis.attack_chains) == 2
    assert analysis.attack_chains[0].steps[0].source_refs == ("F00001", "F00002")
    assert analysis.attack_chains[1].steps[0].source_refs == ("F00001",)
    assert analysis.attack_chains[1].steps[0].technique is not None
    assert analysis.attack_chains[1].steps[0].technique.technique_id == "T1078"


def test_pass_finding_cannot_support_a_chain_step(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = replace(
        sample_result,
        findings=(
            replace(sample_result.findings[0], status=Status.FAIL),
            replace(sample_result.findings[1], status=Status.PASS),
        ),
    )
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response({"claims": [], "attack_chains": [_chain()]}),
    )

    analysis = analyze_result(result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.ERROR
    assert "unknown source finding" in analysis.reason
    assert not analysis.attack_chains


def test_unknown_chain_technique_keeps_valid_conditions_with_partial_status(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-17: unknown ATT&CK IDs do not invalidate unrelated conditions."""
    output = _model_output()
    output["attack_chains"][0]["following_steps"][0]["technique_id"] = "T9999"
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda endpoint, payload: _response(output),
    )

    analysis = analyze_result(sample_result, "http://localhost:1234/chat", "local-model")

    assert analysis.status is SecurityAnalysisStatus.PARTIAL
    assert len(analysis.claims) == 1
    assert not analysis.attack_chains
    assert "not in the bundled catalog" in analysis.reason


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://127.0.0.1:1234/chat",
        "http://example.test:1234/chat",
        "http://127.0.0.1:0/chat",
        "http://user:pass@127.0.0.1:1234/chat",
    ],
)
def test_non_loopback_or_invalid_endpoint_is_rejected(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch, endpoint: str
) -> None:
    """REQ-0021-02."""
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda *_: pytest.fail("invalid endpoint must not issue a request"),
    )

    analysis = analyze_result(sample_result, endpoint, "local-model")

    assert analysis.status is SecurityAnalysisStatus.ERROR
    assert "loopback" in analysis.reason


def test_missing_local_model_is_informational(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-01, 13."""
    monkeypatch.setattr(
        "heimdall.security_analysis._post_json",
        lambda *_: pytest.fail("missing configuration must not issue a request"),
    )

    analysis = analyze_result(sample_result, None, None)

    assert analysis.status is SecurityAnalysisStatus.UNAVAILABLE
    assert analysis.reason


def test_model_timeout_is_reported(
    sample_result: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-0021-13: a slow model fails visibly without affecting source findings."""

    def timeout(*args: object) -> dict[str, Any]:
        raise TimeoutError

    monkeypatch.setattr("heimdall.security_analysis._post_json", timeout)
    analysis = analyze_result(sample_result, "http://localhost:11434/v1/chat/completions", "model")

    assert analysis.status is SecurityAnalysisStatus.ERROR
    assert "timed out after 600 seconds" in analysis.reason
    assert not analysis.claims


def test_coverage_notes_distinguish_unselected_and_incomplete_execution(
    sample_result: ScanResult,
) -> None:
    """REQ-0021-08, REQ-0021-12."""
    findings = (
        replace(sample_result.findings[0], status=Status.ERROR),
        replace(sample_result.findings[1], status=Status.SKIPPED),
    )
    result = replace(
        sample_result,
        findings=findings,
        assessment=ExecutionAssessment(
            providers=(
                ProviderRun("gcp", "completed"),
                ProviderRun("gke", "not_selected"),
                ProviderRun("github", "error"),
            ),
            completeness="partial",
        ),
    )
    analysis = analyze_result(result, None, None)

    notes_by_category = {note.category: note for note in analysis.coverage_notes}
    assert set(notes_by_category) == {
        "unselected_scope",
        "incomplete_provider_execution",
        "incomplete_assessment",
        "check_error",
        "check_skipped",
    }
    assert notes_by_category["unselected_scope"].provider == "gke"
    assert notes_by_category["incomplete_provider_execution"].provider == "github"
    assert notes_by_category["check_error"].source_refs == ("F00001",)
    assert notes_by_category["check_skipped"].source_refs == ("F00002",)
    assert "not assessed" in notes_by_category["unselected_scope"].description


def test_complete_execution_is_not_described_as_complete_security_coverage(
    sample_result: ScanResult,
) -> None:
    """REQ-0021-08, REQ-0021-12."""
    result = replace(
        sample_result,
        assessment=ExecutionAssessment(
            providers=(ProviderRun("gcp", "completed"),),
            completeness="complete",
        ),
    )

    analysis = analyze_result(result, None, None)

    assert any(
        note.category == "execution_complete_not_security_complete"
        for note in analysis.coverage_notes
    )
