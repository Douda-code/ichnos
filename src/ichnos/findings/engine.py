from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from ichnos.coverage import coverage_caveats, coverage_for_window
from ichnos.findings.models import Anchor, CheckRecord, Finding, InvestigationResult
from ichnos.findings.rules import RULES, Rule
from ichnos.query.api import Query


def run_investigation(
    query: Query,
    anchor: Anchor,
    rules: list[Rule] | None = None,
) -> InvestigationResult:
    integrity = query.verify_integrity()
    if not integrity.ok:
        note = f"Evidence integrity unknown: {integrity.summary}."
        return InvestigationResult(
            anchor=anchor,
            findings=(),
            checks=(),
            outcome="insufficient_evidence",
            coverage_caveats=(
                note,
                "In-memory inspection (Step E) is not included in stored event logs.",
            ),
            integrity_ok=False,
            integrity_note=note,
        )
    # Widen coverage because rules inspect nearby events around a point/window anchor.
    coverage = coverage_for_window(
        query,
        anchor.start - timedelta(seconds=120),
        anchor.end + timedelta(seconds=120),
    )
    findings: list[Finding] = []
    checks: list[CheckRecord] = []
    for rule in RULES if rules is None else rules:
        try:
            result = rule(query, anchor, coverage)
            findings.extend(result.findings)
            check = result.check
            if check.found == 0 and check.coverage_status != "covered":
                if "could not confirm" not in check.checked.casefold():
                    check = replace(
                        check,
                        checked=(
                            check.checked.rstrip(". ")
                            + f". Could not confirm absence because required coverage is {check.coverage_status}."
                        ),
                    )
            checks.append(check)
        except Exception as exc:
            rule_id = getattr(rule, "__name__", "unknown_rule")
            checks.append(
                CheckRecord(
                    rule_id=rule_id,
                    checked=f"Could not confirm this check because it raised {type(exc).__name__}.",
                    found=0,
                    coverage_status="unknown",
                    coverage_reasons=(f"Rule error: {type(exc).__name__}.",),
                )
            )

    integrity = query.verify_integrity()
    integrity_ok = integrity.ok
    integrity_note = None if integrity_ok else f"Evidence integrity unknown: {integrity.summary}."

    if not integrity_ok:
        outcome = "insufficient_evidence"
    elif any(finding.rule_id == "av_detection" for finding in findings):
        outcome = "av_detection_present"
    elif any(finding.strength == "strong" for finding in findings) or sum(
        finding.strength == "weak" for finding in findings
    ) >= 2:
        outcome = "indicators_present"
    elif checks and all(check.coverage_status == "covered" for check in checks):
        outcome = "nothing_found_with_coverage"
    else:
        outcome = "insufficient_evidence"

    caveats = list(coverage_caveats(coverage))
    caveats.append("In-memory inspection (Step E) is not included in stored event logs.")
    if integrity_note is not None:
        caveats.insert(0, integrity_note)

    return InvestigationResult(
        anchor=anchor,
        findings=tuple(findings),
        checks=tuple(checks),
        outcome=outcome,
        coverage_caveats=tuple(caveats),
        integrity_ok=integrity_ok,
        integrity_note=integrity_note,
    )
