from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Protocol

from ichnos.config import Settings
from ichnos.coverage import CoverageReport
from ichnos.findings.facts import EvidenceFact
from ichnos.findings.models import Finding
from ichnos.sanitize import clean_text
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.tools.runner import call_tool

AI_CONTEXT_BUDGET_CHARS = 12_000
AI_ANSWER_MAX_CHARS = 4_000
AI_QUESTION_MAX_CHARS = 1_000
AI_TOOL_RESULT_MAX_CHARS = 8_192
AI_TOOL_MAX_STEPS = 3
AI_TOOL_ALLOWLIST = frozenset({"coverage", "investigate_window", "events_in_window"})
_CITATION_RE = re.compile(r"\[event:([^\]\r\n]*)\]")
_CITATION_MARKER_RE = re.compile(r"\[event\b", re.IGNORECASE)
_EVENT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}\Z")
_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization)\b\s*[:=]\s*\S+"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+\S+")
_WINDOWS_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\|\\\\)[^\s,;\"']+")
_POSIX_PATH_RE = re.compile(r"(?<![\w:])/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+")
_URL_RE = re.compile(r"(?i)\bhttps?://[^\s,;\"']+")


class ProviderError(RuntimeError):
    """Base error from a replaceable AI provider."""


class ProviderUnavailable(ProviderError):
    """Raised when no provider is explicitly configured and available."""


@dataclass(frozen=True)
class AIRequest:
    question: str
    context: AIContext


@dataclass(frozen=True)
class AIResponse:
    text: str
    tool_calls: tuple[AIToolRequest, ...] = ()


class AIProvider(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def available(self) -> bool: ...

    def complete(self, request: AIRequest) -> AIResponse: ...


@dataclass(frozen=True)
class AIContext:
    findings: tuple[dict[str, object], ...]
    facts: tuple[dict[str, object], ...]
    coverage: tuple[dict[str, object], ...]
    event_ids: tuple[str, ...]
    omitted: dict[str, int]
    budget_chars: int
    used_chars: int

    def to_json(self) -> str:
        return _context_json(self)


@dataclass(frozen=True)
class AIToolRequest:
    name: str
    arguments: dict[str, object]


@dataclass(frozen=True)
class ToolExecution:
    name: str
    ok: bool
    data: dict[str, object] | list[object]
    error: str | None = None
    truncated: bool = False


@dataclass(frozen=True)
class VerifiedAnswer:
    verified: bool
    answer: str
    citations: tuple[str, ...] = ()
    reason: str | None = None


class UnavailableProvider:
    """Default provider: deliberately disabled and never performs network I/O."""

    name = "unavailable"
    available = False

    def complete(self, _request: AIRequest) -> AIResponse:
        raise ProviderUnavailable("AI provider unavailable or unconfigured")


class StaticTestProvider:
    """Deterministic in-process provider for tests; it never accesses a network."""

    name = "static-test"
    available = True

    def __init__(self, response: AIResponse) -> None:
        self.response = response
        self.requests: list[AIRequest] = []

    def complete(self, request: AIRequest) -> AIResponse:
        self.requests.append(request)
        return self.response


def redact_text(value: str, *, max_len: int = 240) -> str:
    """Conservatively remove secret-like text, URLs, paths, and control characters."""
    redacted = _SECRET_RE.sub(r"\1=[redacted]", value)
    redacted = _BEARER_RE.sub("Bearer [redacted]", redacted)
    redacted = _URL_RE.sub("[redacted URL]", redacted)
    redacted = _WINDOWS_PATH_RE.sub("[redacted path]", redacted)
    redacted = _POSIX_PATH_RE.sub("[redacted path]", redacted)
    return clean_text(redacted, max_len=max_len)


def _safe_event_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and _EVENT_ID_RE.fullmatch(value) is not None
        and redact_text(value, max_len=256) == value
    )


def build_ai_context(
    events: list[Event] | tuple[Event, ...],
    findings: list[Finding] | tuple[Finding, ...],
    facts: list[EvidenceFact] | tuple[EvidenceFact, ...],
    coverage: CoverageReport,
) -> AIContext:
    """Build a bounded context from redacted findings, typed facts, coverage and event IDs."""
    known_ids = {event.event_id for event in events}
    event_ids = sorted(event_id for event_id in known_ids if _safe_event_id(event_id))
    omitted_invalid_event_ids = len(known_ids) - len(event_ids)

    safe_findings = [
        {
            "rule_id": redact_text(item.rule_id, max_len=80),
            "claim": redact_text(item.claim),
            "strength": item.strength,
            "coverage_status": item.coverage_status,
            "event_ids": [event_id for event_id in event_ids if event_id in item.evidence],
        }
        for item in findings
    ]
    safe_facts = [
        {
            "subject_type": item.subject.kind,
            "relation": redact_text(item.relation, max_len=80),
            "object_type": item.object.kind if item.object else None,
            "uncertainty": item.uncertainty,
            "event_ids": [
                event_id for event_id in item.evidence_event_ids
                if event_id in known_ids and event_id in event_ids
            ],
        }
        for item in facts
    ]
    safe_coverage = [
        {
            "source": redact_text(item.source, max_len=80),
            "status": item.status,
            "events_in_window": item.events_in_window,
            "successful_runs": item.successful_runs,
            "failed_runs": item.failed_runs,
        }
        for item in coverage.sources
    ]
    groups: dict[str, list[object]] = {
        "coverage": safe_coverage,
        "findings": safe_findings,
        "facts": safe_facts,
        "event_ids": event_ids,
    }
    selected: dict[str, list[object]] = {name: [] for name in groups}

    for group_name, items in groups.items():
        for item in items:
            trial = {name: list(values) for name, values in selected.items()}
            trial[group_name].append(item)
            omitted = {
                name: len(groups[name]) - len(trial[name])
                + (omitted_invalid_event_ids if name == "event_ids" else 0)
                for name in groups
            }
            if _payload_size(trial, omitted) <= AI_CONTEXT_BUDGET_CHARS:
                selected = trial

    omitted = {
        name: len(groups[name]) - len(selected[name])
        + (omitted_invalid_event_ids if name == "event_ids" else 0)
        for name in groups
    }
    # Keep omission metadata even for unusually large input collections.
    while _payload_size(selected, omitted) > AI_CONTEXT_BUDGET_CHARS:
        candidates = [name for name in ("facts", "findings", "event_ids", "coverage") if selected[name]]
        if not candidates:
            raise ValueError("AI context budget is too small for required metadata")
        selected[candidates[0]].pop()
        omitted[candidates[0]] += 1

    provisional = AIContext(
        findings=tuple(selected["findings"]),  # type: ignore[arg-type]
        facts=tuple(selected["facts"]),  # type: ignore[arg-type]
        coverage=tuple(selected["coverage"]),  # type: ignore[arg-type]
        event_ids=tuple(selected["event_ids"]),  # type: ignore[arg-type]
        omitted=omitted,
        budget_chars=AI_CONTEXT_BUDGET_CHARS,
        used_chars=0,
    )
    return AIContext(
        findings=provisional.findings,
        facts=provisional.facts,
        coverage=provisional.coverage,
        event_ids=provisional.event_ids,
        omitted=provisional.omitted,
        budget_chars=provisional.budget_chars,
        used_chars=len(_context_json(provisional)),
    )


def _payload_size(selected: dict[str, list[object]], omitted: dict[str, int]) -> int:
    payload = {
        **selected,
        "omitted": omitted,
        "budget_chars": AI_CONTEXT_BUDGET_CHARS,
    }
    return len(json.dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True))


def _context_json(context: AIContext) -> str:
    return json.dumps(
        {
            "findings": context.findings,
            "facts": context.facts,
            "coverage": context.coverage,
            "event_ids": context.event_ids,
            "omitted": context.omitted,
            "budget_chars": context.budget_chars,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )


def execute_read_only_plan(
    store: SQLiteStore,
    settings: Settings,
    requests: tuple[AIToolRequest, ...] | list[AIToolRequest],
    *,
    max_steps: int = AI_TOOL_MAX_STEPS,
) -> tuple[ToolExecution, ...]:
    """Run only named L0 read-only tools via the existing policy-gated/audited runner."""
    if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not 1 <= max_steps <= AI_TOOL_MAX_STEPS:
        raise ValueError(f"max_steps must be from 1 to {AI_TOOL_MAX_STEPS}")
    results: list[ToolExecution] = []
    for index, request in enumerate(requests):
        if not isinstance(request, AIToolRequest):
            name, arguments = "[invalid-request]", {}
        else:
            name, arguments = request.name, request.arguments
        if not isinstance(name, str):
            name = "[invalid-name]"
        safe_name = redact_text(name, max_len=80)
        if index >= max_steps:
            _audit_rejected_plan_step(store, safe_name, arguments, "AI plan step budget exceeded")
            results.append(ToolExecution(safe_name, False, {}, "AI plan step budget exceeded"))
            continue
        if name not in AI_TOOL_ALLOWLIST:
            _audit_rejected_plan_step(store, safe_name, arguments, "tool is not in the AI read-only allowlist")
            results.append(ToolExecution(safe_name, False, {}, "tool is not in the AI read-only allowlist"))
            continue
        result = call_tool(store, settings, name, arguments, caller="ai_plan")
        if not result.ok:
            error = redact_text(result.error or "tool failed", max_len=300)
            results.append(ToolExecution(safe_name, False, {}, error))
            continue
        safe_data = _safe_ai_tool_data(name, result.data, store)
        encoded = json.dumps(safe_data, ensure_ascii=True, separators=(",", ":"), default=str)
        if len(encoded) > AI_TOOL_RESULT_MAX_CHARS:
            results.append(
                ToolExecution(
                    safe_name,
                    True,
                    {"omitted": True, "reason": "result exceeds AI tool result size limit"},
                    truncated=True,
                )
            )
        else:
            results.append(ToolExecution(safe_name, True, safe_data, truncated=result.truncated))
    return tuple(results)


def _safe_ai_tool_data(
    name: str,
    data: dict[str, object] | list[object],
    store: SQLiteStore,
) -> dict[str, object]:
    if not isinstance(data, dict):
        return {"omitted": True, "reason": "unexpected tool result shape"}
    if name == "events_in_window":
        items = data.get("items")
        event_ids = [
            item["event_id"]
            for item in items if isinstance(item, dict)
            and _safe_event_id(item.get("event_id"))
            and store.get(item["event_id"]) is not None
        ] if isinstance(items, list) else []
        return {"event_ids": event_ids}
    if name == "coverage":
        sources = data.get("sources")
        safe_sources = []
        if isinstance(sources, list):
            for source in sources:
                if not isinstance(source, dict):
                    continue
                safe_sources.append({
                    "source": redact_text(str(source.get("source", "")), max_len=80),
                    "status": source.get("status"),
                    "events_in_window": source.get("events_in_window"),
                    "successful_runs": source.get("successful_runs"),
                    "failed_runs": source.get("failed_runs"),
                })
        return {"sources": safe_sources}
    findings = data.get("findings")
    safe_findings = []
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            raw_ids = finding.get("evidence")
            event_ids = [
                event_id for event_id in raw_ids
                if _safe_event_id(event_id) and store.get(event_id) is not None
            ] if isinstance(raw_ids, list) else []
            safe_findings.append({
                "rule_id": redact_text(str(finding.get("rule_id", "")), max_len=80),
                "claim": redact_text(str(finding.get("claim", ""))),
                "strength": finding.get("strength"),
                "coverage_status": finding.get("coverage_status"),
                "event_ids": event_ids,
            })
    return {
        "outcome": data.get("outcome"),
        "findings": safe_findings,
    }


def _audit_rejected_plan_step(
    store: SQLiteStore,
    name: str,
    arguments: object,
    reason: str,
) -> None:
    from ichnos.tools.audit import utc_now_text

    store.audit_append({
        "time": utc_now_text(),
        "caller": "ai_plan",
        "tool": name,
        "level": 0,
        "params": arguments,
        "ok": False,
        "error": reason,
        "result_count": 0,
    })


def verify_answer(response: AIResponse, context: AIContext, store: SQLiteStore) -> VerifiedAnswer:
    """Accept an answer only if every strict event citation exists in both context and store."""
    insufficient = VerifiedAnswer(
        False,
        "Insufficient evidence: citations could not be verified; no AI answer is presented.",
        reason="citation verification failed",
    )
    if not isinstance(response, AIResponse) or not isinstance(response.text, str):
        return insufficient
    if len(response.text) > AI_ANSWER_MAX_CHARS:
        return insufficient
    markers = list(_CITATION_MARKER_RE.finditer(response.text))
    citations = list(_CITATION_RE.finditer(response.text))
    if not markers or len(markers) != len(citations):
        return insufficient
    ids = [match.group(1) for match in citations]
    if not ids or any(not _EVENT_ID_RE.fullmatch(event_id) for event_id in ids):
        return insufficient
    known_ids = set(context.event_ids)
    if any(event_id not in known_ids or store.get(event_id) is None for event_id in ids):
        return insufficient
    answer = redact_text(response.text, max_len=AI_ANSWER_MAX_CHARS)
    return VerifiedAnswer(True, answer, tuple(dict.fromkeys(ids)))


def ask(
    question: str,
    context: AIContext,
    provider: AIProvider,
    store: SQLiteStore,
) -> VerifiedAnswer:
    """Ask a replaceable provider using only bounded context; never trusts raw response."""
    if not isinstance(question, str) or not question.strip():
        raise ValueError("question must not be empty")
    safe_question = redact_text(question, max_len=AI_QUESTION_MAX_CHARS)
    try:
        response = provider.complete(AIRequest(safe_question, context))
    except ProviderUnavailable:
        raise
    except ProviderError:
        return VerifiedAnswer(
            False,
            "Insufficient evidence: the AI provider did not return a verifiable answer.",
            reason="provider error",
        )
    return verify_answer(response, context, store)
