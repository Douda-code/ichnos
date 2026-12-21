from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from ichnos.schema.event import Event

CoverageStatus = Literal["covered", "partial", "unknown"]
FindingStrength = Literal["weak", "strong"]
Outcome = Literal[
    "av_detection_present",
    "indicators_present",
    "nothing_found_with_coverage",
    "insufficient_evidence",
]


@dataclass(frozen=True)
class Anchor:
    kind: Literal["detection", "window", "process", "file"]
    event: Event | None
    start: datetime
    end: datetime
    target: str | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    claim: str
    evidence: tuple[str, ...]
    strength: FindingStrength
    benign_alternatives: tuple[str, ...]
    required_sources: tuple[str, ...]
    coverage_status: CoverageStatus
    needed_followup: str
    routine_note: str | None = None


@dataclass(frozen=True)
class CheckRecord:
    rule_id: str
    checked: str
    found: int
    coverage_status: CoverageStatus
    coverage_reasons: tuple[str, ...]


@dataclass(frozen=True)
class RuleResult:
    findings: tuple[Finding, ...]
    check: CheckRecord


@dataclass(frozen=True)
class InvestigationResult:
    anchor: Anchor
    findings: tuple[Finding, ...]
    checks: tuple[CheckRecord, ...]
    outcome: Outcome
    coverage_caveats: tuple[str, ...]
    integrity_ok: bool = True
    integrity_note: str | None = None
