from __future__ import annotations

from ichnos.findings.models import InvestigationResult
from ichnos.findings.rules import bound_text

_OUTCOME_TEXT = {
    "av_detection_present": "Windows Defender recorded a detection; see the findings.",
    "indicators_present": "Some recorded activity deserves a closer look; this is not a verdict.",
    "nothing_found_with_coverage": "Nothing notable was found in the records, and the recorders covered this period. This does not rule out activity that no recorder captured.",
    "insufficient_evidence": "The records do not cover this period well enough to say.",
}


def render_investigation(result: InvestigationResult) -> str:
    # Tests guard authored wording; display cleaning must preserve evidence terms.
    lines = ["Outcome", bound_text(_OUTCOME_TEXT[result.outcome])]
    if not result.integrity_ok and result.integrity_note:
        lines.append(bound_text(result.integrity_note))
    lines.extend(["", "What was checked"])
    if result.checks:
        for check in result.checks:
            line = f"- {check.checked} Found {check.found}; coverage: {check.coverage_status}."
            if check.coverage_reasons:
                line += " " + "; ".join(check.coverage_reasons)
            lines.append(bound_text(line))
    else:
        lines.append("- No checks were run; evidence is insufficient.")

    lines.extend(["", "Findings"])
    if result.findings:
        for finding in result.findings:
            lines.append(f"- {bound_text(finding.claim)} [{finding.strength}]")
            lines.append(f"  Evidence: {', '.join(bound_text(item) for item in finding.evidence)}")
            if finding.routine_note:
                lines.append(f"  {bound_text(finding.routine_note)}")
            alternatives = "; ".join(bound_text(item) for item in finding.benign_alternatives)
            lines.append("  Could also be: " + (alternatives or "no alternative recorded"))
            lines.append(f"  To learn more: {bound_text(finding.needed_followup)}")
    else:
        lines.append("(none)")

    lines.extend(["", "Limits"])
    lines.extend(f"- {bound_text(caveat)}" for caveat in result.coverage_caveats)
    return "\n".join(lines)
