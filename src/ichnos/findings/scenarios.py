from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from ichnos.findings.models import Finding, InvestigationResult, Outcome

QuestionStatus = Literal["answered", "partly", "missing"]


@dataclass(frozen=True)
class ScenarioQuestion:
    question_id: str
    step: Literal["A", "B", "C", "D", "E"]
    prompt: str
    expected_status: QuestionStatus
    required_rule_ids: tuple[str, ...] = ()
    required_evidence_ids: tuple[str, ...] = ()
    required_claim_terms: tuple[str, ...] = ()
    required_caveat_terms: tuple[str, ...] = ()
    required_partial_terms: tuple[str, ...] = ()
    forbidden_rule_ids: tuple[str, ...] = ()
    forbidden_evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScenarioAnswerKey:
    scenario_id: str
    title: str
    expected_outcome: Outcome
    questions: tuple[ScenarioQuestion, ...]


@dataclass(frozen=True)
class QuestionScore:
    question_id: str
    step: str
    expected_status: QuestionStatus
    passed: bool
    missing_rules: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    missing_claims: tuple[str, ...]
    missing_caveats: tuple[str, ...]
    actual_status: QuestionStatus | None = None
    status_matched: bool = True
    unexpected_rules: tuple[str, ...] = ()
    unexpected_evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScenarioScore:
    scenario_id: str
    outcome_matched: bool
    expected_outcome: Outcome
    actual_outcome: Outcome
    question_scores: tuple[QuestionScore, ...]
    passed: bool


def score_investigation(result: InvestigationResult, key: ScenarioAnswerKey) -> ScenarioScore:
    """Score deterministic InvestigationResult output against a scenario answer key."""
    findings_by_rule: dict[str, list[Finding]] = {}
    all_evidence: set[str] = set()
    for finding in result.findings:
        findings_by_rule.setdefault(finding.rule_id, []).append(finding)
        all_evidence.update(finding.evidence)

    caveat_blob = "\n".join(
        [
            *result.coverage_caveats,
            *(check.checked for check in result.checks),
            *(reason for check in result.checks for reason in check.coverage_reasons),
            *(finding.claim for finding in result.findings),
            *(finding.needed_followup for finding in result.findings),
            *(finding.routine_note or "" for finding in result.findings),
        ]
    ).casefold()

    question_scores: list[QuestionScore] = []
    for question in key.questions:
        missing_rules = tuple(
            rule_id for rule_id in question.required_rule_ids if rule_id not in findings_by_rule
        )
        unexpected_rules = tuple(
            rule_id for rule_id in question.forbidden_rule_ids if rule_id in findings_by_rule
        )
        unexpected_evidence = tuple(
            event_id
            for event_id in question.forbidden_evidence_ids
            if any(event_id in finding.evidence for finding in result.findings)
        )
        if question.required_rule_ids:
            scoped_findings = [
                finding
                for rule_id in question.required_rule_ids
                for finding in findings_by_rule.get(rule_id, ())
            ]
        else:
            scoped_findings = list(result.findings)

        scoped_evidence = {ev for finding in scoped_findings for ev in finding.evidence}
        evidence_pool = scoped_evidence if question.required_rule_ids else all_evidence
        missing_evidence = tuple(
            ev_id for ev_id in question.required_evidence_ids if ev_id not in evidence_pool
        )

        claim_blob = "\n".join(
            [
                *(finding.claim for finding in scoped_findings),
                *(finding.routine_note or "" for finding in scoped_findings),
            ]
        ).casefold()
        missing_claims = tuple(
            term for term in question.required_claim_terms if term.casefold() not in claim_blob
        )
        missing_caveats = tuple(
            term for term in question.required_caveat_terms if term.casefold() not in caveat_blob
        )

        answer_requirements = (
            len(question.required_rule_ids)
            + len(question.required_evidence_ids)
            + len(question.required_claim_terms)
        )
        satisfied_requirements = answer_requirements - (
            len(missing_rules) + len(missing_evidence) + len(missing_claims)
        )
        partial_status = any(
            term.casefold() in claim_blob or term.casefold() in caveat_blob
            for term in question.required_partial_terms
        )
        if answer_requirements == 0 or satisfied_requirements == 0:
            actual_status: QuestionStatus = "missing"
        elif satisfied_requirements < answer_requirements:
            actual_status = "partly"
        elif partial_status:
            actual_status = "partly"
        else:
            actual_status = "answered"
        status_matched = actual_status == question.expected_status
        passed = (
            status_matched
            and not missing_rules
            and not missing_evidence
            and not missing_claims
            and not missing_caveats
            and not unexpected_rules
            and not unexpected_evidence
        )
        question_scores.append(
            QuestionScore(
                question_id=question.question_id,
                step=question.step,
                expected_status=question.expected_status,
                actual_status=actual_status,
                status_matched=status_matched,
                passed=passed,
                missing_rules=missing_rules,
                missing_evidence=missing_evidence,
                missing_claims=missing_claims,
                missing_caveats=missing_caveats,
                unexpected_rules=unexpected_rules,
                unexpected_evidence=unexpected_evidence,
            )
        )

    outcome_matched = result.outcome == key.expected_outcome
    passed = outcome_matched and all(item.passed for item in question_scores)
    return ScenarioScore(
        scenario_id=key.scenario_id,
        outcome_matched=outcome_matched,
        expected_outcome=key.expected_outcome,
        actual_outcome=result.outcome,
        question_scores=tuple(question_scores),
        passed=passed,
    )
