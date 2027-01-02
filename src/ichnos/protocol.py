from __future__ import annotations

import hashlib
import json
import platform
import socket
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Literal

from ichnos.config import Settings
from ichnos.coverage import CoverageReport, coverage_for_window
from ichnos.findings.baseline import burst_context, is_routine
from ichnos.findings.engine import run_investigation
from ichnos.findings.facts import build_evidence_facts, group_event_bursts
from ichnos.findings.models import Anchor, Finding, InvestigationResult
from ichnos.ingest import IngestReport, ingest_all
from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore

MAX_PROTOCOL_HOURS = 365 * 24
DEFAULT_PROTOCOL_HOURS = 1
_STATE_SCHEMA_VERSION = 2
_EVIDENCE_ID_LIMIT = 100

StageStatus = Literal["completed", "partial", "failed", "blocked"]


@dataclass(frozen=True)
class StageSpec:
    name: str
    description: str
    depends_on: tuple[str, ...] = ()


@dataclass(frozen=True)
class SubprotocolSpec:
    name: str
    description: str
    categories: tuple[str, ...]
    rule_ids: tuple[str, ...]


@dataclass(frozen=True)
class ProtocolSpec:
    name: str
    description: str
    default_hours: int
    max_hours: int
    result_schema_version: int
    stages: tuple[StageSpec, ...]
    subprotocols: tuple[SubprotocolSpec, ...]


@dataclass(frozen=True)
class StageCheckpoint:
    name: str
    status: StageStatus
    started_at: datetime
    completed_at: datetime
    summary: str
    event_ids: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class SubprotocolResult:
    name: str
    selected: bool
    reason: str
    event_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]


@dataclass(frozen=True)
class ProtocolResult:
    schema_version: int
    protocol: str
    classification: str
    partial: bool
    started_at: datetime
    completed_at: datetime
    window_start: datetime
    window_end: datetime
    hours: int
    integrity_ok: bool
    integrity_summary: str
    stages: tuple[StageCheckpoint, ...]
    source_coverage: tuple[dict[str, object], ...]
    findings: tuple[Finding, ...]
    checks: tuple[dict[str, object], ...]
    subprotocols: tuple[SubprotocolResult, ...]
    finding_changes: tuple[dict[str, object], ...]
    baseline_context: tuple[dict[str, object], ...]
    burst_groups: tuple[dict[str, object], ...]
    evidence_event_ids: tuple[str, ...]
    omitted_event_id_count: int
    caveats: tuple[str, ...]
    limitations: tuple[str, ...]
    comparison: str

    def to_dict(self) -> dict[str, object]:
        return _json_value(asdict(self))


_STAGES = (
    StageSpec("integrity_preflight", "Verify stored evidence before collection or query."),
    StageSpec("collect", "Read configured collectors within their existing event bounds.", ("integrity_preflight",)),
    StageSpec("integrity", "Verify event, collection-run, and audit integrity after collection.", ("collect",)),
    StageSpec("coverage", "Establish configured-source coverage and collection caveats.", ("integrity",)),
    StageSpec("parse_normalize", "Read normalized events and derive typed evidence facts.", ("coverage",)),
    StageSpec("noise_baseline", "Apply documented routine context and provenance-preserving burst groups.", ("parse_normalize",)),
    StageSpec("deterministic_checks", "Run the kernel's deterministic findings rules.", ("noise_baseline",)),
    StageSpec("subprotocol_routing", "Select implemented, evidence-triggered subprotocols.", ("deterministic_checks",)),
    StageSpec("compare_state", "Compare only compatible local snapshots.", ("subprotocol_routing",)),
    StageSpec("persist_state", "Save a privacy-minimized local comparison snapshot.", ("compare_state",)),
)

_SUBPROTOCOLS = (
    SubprotocolSpec(
        "downloaded-file",
        "Review recorded download tags, file writes, Defender detections, and copied browser downloads.",
        ("download_tag", "file_stream", "defender_detection", "browser_download"),
        ("download_source", "browser_history_downloads", "av_detection", "targeted_analysis_results"),
    ),
    SubprotocolSpec(
        "newly-installed-program",
        "Review recorded service/task installation and registration evidence.",
        ("file_create", "service_entry", "scheduled_task", "security_service_install", "system_service_install", "security_task_create"),
        ("system_changes",),
    ),
    SubprotocolSpec(
        "unexpected-terminal-process",
        "Route recorded shell/interpreter process starts for review; the name alone is not a verdict.",
        ("process_create",),
        ("process_activity",),
    ),
    SubprotocolSpec(
        "persistence-service-task-changes",
        "Review recorded persistence writes and service/task changes.",
        ("registry_set", "registry_change", "service_entry", "scheduled_task", "security_service_install", "system_service_install", "security_task_create"),
        ("persistence_writes", "system_changes"),
    ),
    SubprotocolSpec(
        "browser-provenance-check",
        "Compare available download-tag and copied Chromium download provenance evidence.",
        ("download_tag", "browser_download"),
        ("download_source", "browser_history_downloads"),
    ),
)

REGULAR_PROTOCOL = ProtocolSpec(
    name="regular",
    description="Bounded local evidence collection, coverage-first deterministic checks, and cautious comparison.",
    default_hours=DEFAULT_PROTOCOL_HOURS,
    max_hours=MAX_PROTOCOL_HOURS,
    result_schema_version=2,
    stages=_STAGES,
    subprotocols=_SUBPROTOCOLS,
)

PROTOCOLS: dict[str, ProtocolSpec] = {"regular": REGULAR_PROTOCOL}

_COLLECTOR_EVENT_SOURCES = {
    "sysmon": "sysmon",
    "defender": "defender",
    "winlog": "windows_eventlog",
    "powershell": "powershell_operational",
    "windows_security": "windows_security",
    "windows_system": "windows_system",
    "download_tags": "zone_identifier",
    "services": "windows_services",
    "scheduled_tasks": "scheduled_tasks",
    "filtering_platform": "windows_wfp",
}

_TERMINAL_NAMES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "bash.exe", "sh.exe",
}

_LIMITATIONS = (
    "This protocol reports recorded evidence and coverage only; it never establishes that the device is normal or safe.",
    "Collection is bounded by configured collectors and max_events; operating-system permissions, source policy, retention, and sensor configuration can limit evidence.",
    "In-memory inspection and telemetry/artifact types without implemented collectors are not covered; copied Chromium support is limited to downloads and redirect chains.",
    "Subprotocol routing selects implemented checks only; it does not invoke AI, external plugins, network services, or state-changing tools.",
    "The SQLite database is unencrypted and can contain sensitive raw evidence; hash chains detect inconsistent edits but do not prevent a complete rewrite.",
    "Local snapshots contain hashed host/database identities and finding fingerprints, not raw event content; snapshots are not encrypted or independently tamper-proof.",
    "An external HMAC checkpoint is a shared-secret integrity check, not a public-key signature; keep its key and checkpoint outside the database.",
)


def run_regular_protocol(
    store: SQLiteStore,
    settings: Settings,
    *,
    hours: int = DEFAULT_PROTOCOL_HOURS,
    now: datetime | None = None,
    state_path: str | Path | None = None,
    database_identity: str | Path | None = None,
    collector: Callable[[SQLiteStore, Settings], dict[str, IngestReport | str]] | None = None,
) -> ProtocolResult:
    """Run the regular protocol using only the existing bounded collector and kernel APIs."""
    if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= MAX_PROTOCOL_HOURS:
        raise ValueError(f"hours must be between 1 and {MAX_PROTOCOL_HOURS}")
    end = now or datetime.now(timezone.utc)
    _require_utc(end)
    start = end - timedelta(hours=hours)
    started_at = datetime.now(timezone.utc)
    stages: list[StageCheckpoint] = []
    empty_coverage: tuple[dict[str, object], ...] = ()
    source_events: list[Event] = []
    findings: tuple[Finding, ...] = ()
    checks: tuple[dict[str, object], ...] = ()
    subprotocol_results: tuple[SubprotocolResult, ...] = ()
    finding_changes: tuple[dict[str, object], ...] = ()
    baseline_context: tuple[dict[str, object], ...] = ()
    burst_groups: tuple[dict[str, object], ...] = ()
    caveats: list[str] = []
    partial = False
    integrity_ok = False
    integrity_summary = "integrity was not verified"
    comparison = "not compared"

    preflight_start = datetime.now(timezone.utc)
    preflight = store.verify_integrity()
    integrity_ok = preflight.ok
    integrity_summary = preflight.summary
    stages.append(_checkpoint(
        "integrity_preflight",
        "completed" if preflight.ok else "failed",
        preflight_start,
        f"Preflight integrity: {preflight.summary}",
        errors=() if preflight.ok else (preflight.summary,),
    ))
    if not preflight.ok:
        partial = True
        caveats.append(f"Evidence integrity is not verified: {preflight.summary}")
        caveats.extend(_LIMITATIONS)
        return _result(
            started_at, datetime.now(timezone.utc), start, end, hours, False, integrity_summary, stages,
            empty_coverage, findings, checks, subprotocol_results, finding_changes,
            baseline_context, burst_groups, (), 0, caveats, comparison,
            partial=True,
        )

    collection_start = datetime.now(timezone.utc)
    collection_results: dict[str, IngestReport | str] = {}
    collection_errors: list[str] = []
    try:
        collection_results = (collector or ingest_all)(store, settings)
        for name, result in collection_results.items():
            if isinstance(result, str):
                collection_errors.append(f"{name}: {result}")
                continue
            if result.errors:
                collection_errors.extend(f"{name}: {error}" for error in result.errors)
            if result.unsupported:
                collection_errors.append(f"{name}: {result.unsupported} unsupported record(s)")
            if result.malformed_count:
                collection_errors.append(f"{name}: {result.malformed_count} malformed record(s)")
        collection_failed = bool(settings.enabled_sources) and not any(
            isinstance(result, IngestReport) and not result.errors
            for result in collection_results.values()
        )
        if collection_failed:
            collection_errors.append("No configured collection source completed successfully.")
        partial = bool(collection_errors)
        summary = (
            f"Collected {len(collection_results)}/{len(settings.enabled_sources)} configured source(s); "
            f"{len(collection_errors)} source error(s)."
        )
        stages.append(_checkpoint(
            "collect",
            "failed" if collection_failed else ("partial" if collection_errors else "completed"),
            collection_start,
            summary,
            errors=tuple(collection_errors),
        ))
    except Exception as exc:
        partial = True
        message = f"Collection stage failed: {type(exc).__name__}: {exc}"
        collection_errors.append(message)
        stages.append(_checkpoint("collect", "failed", collection_start, message, errors=(message,)))

    integrity_start = datetime.now(timezone.utc)
    integrity = store.verify_integrity()
    integrity_ok = integrity.ok
    integrity_summary = integrity.summary
    stages.append(_checkpoint(
        "integrity",
        "completed" if integrity.ok else "failed",
        integrity_start,
        f"Post-collection integrity: {integrity.summary}",
        errors=() if integrity.ok else (integrity.summary,),
    ))
    if not integrity.ok:
        partial = True
        caveats.append(f"Evidence integrity is not verified: {integrity.summary}; stored evidence was not queried.")
        caveats.extend(_LIMITATIONS)
        return _result(
            started_at, datetime.now(timezone.utc), start, end, hours, False, integrity_summary, stages,
            empty_coverage, findings, checks, subprotocol_results, finding_changes,
            baseline_context, burst_groups, (), 0, caveats, comparison,
            partial=True,
        )

    query = Query(store)
    coverage_report: CoverageReport | None = None
    coverage_start = datetime.now(timezone.utc)
    try:
        coverage_report = coverage_for_window(query, start, end)
        enabled_sources = set(settings.enabled_sources)
        collector_by_event_source = {
            event_source: collector_name
            for collector_name, event_source in _COLLECTOR_EVENT_SOURCES.items()
        }
        source_coverage_items = [
            _coverage_summary(
                item.source,
                item,
                collection_results.get(collector_by_event_source.get(item.source, item.source)),
                enabled=item.source in {
                    _COLLECTOR_EVENT_SOURCES.get(name, name)
                    for name in enabled_sources
                },
            )
            for item in coverage_report.sources
        ]
        known_event_sources = {item.source for item in coverage_report.sources}
        source_coverage_items.extend(
            _coverage_summary(source, None, collection_results.get(source), enabled=True)
            for source in settings.enabled_sources
            if _COLLECTOR_EVENT_SOURCES.get(source, source) not in known_event_sources
        )
        source_coverage = tuple(source_coverage_items)
        caveats.extend(
            f"Coverage for {item['source']} is {item['status']}: {' '.join(item['reasons'])}"
            for item in source_coverage
            if item["status"] != "covered"
        )
        caveats.extend(coverage_report.category_notes)
        coverage_partial = any(item["status"] != "covered" for item in source_coverage)
        partial = partial or coverage_partial
        stages.append(_checkpoint(
            "coverage",
            "partial" if coverage_partial else "completed",
            coverage_start,
            f"Coverage established for {len(source_coverage)} configured source(s).",
        ))
    except Exception as exc:
        source_coverage = ()
        partial = True
        message = f"Coverage stage failed: {type(exc).__name__}: {exc}"
        caveats.append(message)
        stages.append(_checkpoint("coverage", "failed", coverage_start, message, errors=(message,)))

    normalize_start = datetime.now(timezone.utc)
    try:
        source_events = query.events_in_window(start, end)
        facts = build_evidence_facts(source_events)
        stages.append(_checkpoint(
            "parse_normalize",
            "completed",
            normalize_start,
            f"Read {len(source_events)} normalized event(s); derived {len(facts)} typed fact(s).",
            tuple(event.event_id for event in source_events[:_EVIDENCE_ID_LIMIT]),
        ))
    except Exception as exc:
        partial = True
        message = f"Normalization stage failed: {type(exc).__name__}: {exc}"
        caveats.append(message)
        stages.append(_checkpoint("parse_normalize", "failed", normalize_start, message, errors=(message,)))

    noise_start = datetime.now(timezone.utc)
    try:
        routine_events = {
            event.event_id: entry
            for event in source_events
            if (entry := is_routine(event)) is not None
        }
        context = burst_context(source_events)
        baseline_items: list[dict[str, object]] = [
            {
                "name": entry.name,
                "reason": entry.reason,
                "source": entry.source,
                "added": entry.added,
                "event_ids": (event_id,),
            }
            for event_id, entry in routine_events.items()
        ]
        if context is not None:
            entry, event_ids = context
            baseline_items.append({
                "name": entry.name,
                "reason": entry.reason,
                "source": entry.source,
                "added": entry.added,
                "event_ids": event_ids,
                "grouped_only": True,
            })
        baseline_context = tuple(baseline_items)
        burst_groups = tuple(
            {
                "fingerprint": burst.fingerprint,
                "event_ids": burst.event_ids,
                "first_seen": burst.first_seen.timestamp,
                "last_seen": burst.last_seen.timestamp,
                "count": burst.count,
            }
            for burst in group_event_bursts(source_events)
            if burst.count > 1
        )
        stages.append(_checkpoint(
            "noise_baseline",
            "completed",
            noise_start,
            f"Applied {len(routine_events)} documented routine annotations and retained {len(burst_groups)} provenance group(s).",
            tuple(routine_events)[:_EVIDENCE_ID_LIMIT],
        ))
    except Exception as exc:
        routine_events = {}
        partial = True
        message = f"Baseline/grouping stage failed: {type(exc).__name__}: {exc}"
        caveats.append(message)
        stages.append(_checkpoint("noise_baseline", "failed", noise_start, message, errors=(message,)))

    check_start = datetime.now(timezone.utc)
    investigation: InvestigationResult | None = None
    if coverage_report is not None:
        try:
            investigation = run_investigation(
                query,
                Anchor(kind="window", event=None, start=start, end=end),
            )
            findings = tuple(
                finding
                for finding in investigation.findings
                if not finding.evidence
                or not all(event_id in routine_events for event_id in finding.evidence)
            )
            checks = tuple(asdict(check) for check in investigation.checks)
            suppressed = len(investigation.findings) - len(findings)
            partial = partial or not investigation.integrity_ok or any(
                check.coverage_status != "covered" for check in investigation.checks
            )
            stages.append(_checkpoint(
                "deterministic_checks",
                "partial" if partial else "completed",
                check_start,
                f"Ran {len(investigation.checks)} deterministic check(s); "
                f"{len(findings)} finding(s) require review; {suppressed} baseline-only finding(s) annotated.",
                tuple(event_id for finding in findings for event_id in finding.evidence)[:_EVIDENCE_ID_LIMIT],
            ))
        except Exception as exc:
            partial = True
            message = f"Deterministic check stage failed: {type(exc).__name__}: {exc}"
            caveats.append(message)
            stages.append(_checkpoint("deterministic_checks", "failed", check_start, message, errors=(message,)))
    else:
        partial = True
        stages.append(_checkpoint(
            "deterministic_checks",
            "blocked",
            check_start,
            "Checks were not run because source coverage could not be established.",
            errors=("coverage unavailable",),
        ))

    routing_start = datetime.now(timezone.utc)
    subprotocol_results = _route_subprotocols(source_events, findings)
    stages.append(_checkpoint(
        "subprotocol_routing",
        "completed",
        routing_start,
        f"Selected {sum(item.selected for item in subprotocol_results)} evidence-triggered subprotocol(s).",
        tuple(event_id for item in subprotocol_results for event_id in item.event_ids)[:_EVIDENCE_ID_LIMIT],
    ))

    state_file = Path(state_path) if state_path is not None else settings.data_dir / "protocol-state.json"
    machine_identity, machine_context = _machine_context(end)
    db_identity = _identity_hash(str(database_identity or getattr(store, "path", "in-memory")))
    coverage_contract = _coverage_contract(source_coverage)
    current_fingerprints = _finding_fingerprints(findings, source_events)
    state_payload = {
        "schema_version": _STATE_SCHEMA_VERSION,
        "protocol": REGULAR_PROTOCOL.name,
        "machine_identity": machine_identity,
        "machine_context": machine_context,
        "database_identity": db_identity,
        "window_hours": hours,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "coverage_contract": coverage_contract,
        "source_coverage": [
            {
                "source": item.get("source"),
                "event_source": item.get("event_source"),
                "enabled": item.get("enabled"),
                "status": item.get("status"),
                "config_hash": item.get("config_hash"),
                "events_in_window": item.get("events_in_window"),
            }
            for item in source_coverage
        ],
        "enabled_sources": sorted(settings.enabled_sources),
        "finding_fingerprints": current_fingerprints,
        "routine_activity": _routine_activity(source_events, routine_events),
        "source_config": _source_config(query, settings.enabled_sources),
    }
    compare_start = datetime.now(timezone.utc)
    previous: dict[str, object] | None = None
    snapshot_read_ok = True
    try:
        previous = _read_snapshot(state_file)
        finding_changes, comparison = _compare_snapshots(
            previous,
            state_payload,
            current_fingerprints,
            start,
        )
        stages.append(_checkpoint(
            "compare_state",
            "completed" if comparison in {"compatible", "no prior snapshot"} else "partial",
            compare_start,
            f"Comparison: {comparison}; classified {len(finding_changes)} finding change(s).",
        ))
    except Exception as exc:
        snapshot_read_ok = False
        partial = True
        comparison = f"unavailable: {type(exc).__name__}"
        message = f"Comparison stage failed: {type(exc).__name__}: {exc}"
        caveats.append(message)
        stages.append(_checkpoint("compare_state", "failed", compare_start, message, errors=(message,)))

    persist_start = datetime.now(timezone.utc)
    if snapshot_read_ok:
        try:
            _write_snapshot(state_file, state_payload)
            stages.append(_checkpoint(
                "persist_state",
                "completed",
                persist_start,
                "Saved a local snapshot containing hashed identities, coverage/configuration metadata, routine counts, and finding fingerprints.",
            ))
        except Exception as exc:
            partial = True
            message = f"Snapshot persistence failed: {type(exc).__name__}: {exc}"
            caveats.append(message)
            stages.append(_checkpoint("persist_state", "failed", persist_start, message, errors=(message,)))
    else:
        message = "Snapshot was not replaced because the previous local state could not be read safely."
        caveats.append(message)
        stages.append(_checkpoint("persist_state", "blocked", persist_start, message, errors=(message,)))

    if findings:
        classification = "findings_require_review"
    elif not integrity_ok or partial or any(item.get("status") != "covered" for item in source_coverage):
        classification = "insufficient_or_unknown_coverage"
    else:
        classification = "no_notable_findings"
    evidence_ids = _deduplicate(
        [event.event_id for event in source_events]
        + [event_id for finding in findings for event_id in finding.evidence]
        + [event_id for item in baseline_context for event_id in item.get("event_ids", ())]
    )
    omitted = max(0, len(evidence_ids) - _EVIDENCE_ID_LIMIT)
    caveats.extend(_LIMITATIONS)
    caveats.extend(collection_errors)
    return _result(
        started_at, datetime.now(timezone.utc), start, end, hours, integrity_ok, integrity_summary, stages,
        source_coverage, findings, checks, subprotocol_results, finding_changes,
        baseline_context, burst_groups, tuple(evidence_ids[:_EVIDENCE_ID_LIMIT]),
        omitted, caveats, comparison, classification=classification, partial=partial,
    )


def _result(
    started_at: datetime,
    completed_at: datetime,
    window_start: datetime,
    window_end: datetime,
    hours: int,
    integrity_ok: bool,
    integrity_summary: str,
    stages: list[StageCheckpoint],
    source_coverage: tuple[dict[str, object], ...],
    findings: tuple[Finding, ...],
    checks: tuple[dict[str, object], ...],
    subprotocols: tuple[SubprotocolResult, ...],
    finding_changes: tuple[dict[str, object], ...],
    baseline_context: tuple[dict[str, object], ...],
    burst_groups: tuple[dict[str, object], ...],
    evidence_event_ids: tuple[str, ...],
    omitted_event_id_count: int,
    caveats: list[str],
    comparison: str,
    *,
    classification: str = "insufficient_or_unknown_coverage",
    partial: bool = True,
) -> ProtocolResult:
    return ProtocolResult(
        schema_version=REGULAR_PROTOCOL.result_schema_version,
        protocol=REGULAR_PROTOCOL.name,
        classification=classification,
        partial=partial,
        started_at=started_at,
        completed_at=completed_at,
        window_start=window_start,
        window_end=window_end,
        hours=hours,
        integrity_ok=integrity_ok,
        integrity_summary=integrity_summary,
        stages=tuple(stages),
        source_coverage=source_coverage,
        findings=findings,
        checks=checks,
        subprotocols=subprotocols,
        finding_changes=finding_changes,
        baseline_context=baseline_context,
        burst_groups=burst_groups,
        evidence_event_ids=evidence_event_ids,
        omitted_event_id_count=omitted_event_id_count,
        caveats=tuple(dict.fromkeys(caveats)),
        limitations=_LIMITATIONS,
        comparison=comparison,
    )


def _checkpoint(
    name: str,
    status: StageStatus,
    started_at: datetime,
    summary: str,
    event_ids: tuple[str, ...] = (),
    errors: tuple[str, ...] = (),
) -> StageCheckpoint:
    return StageCheckpoint(
        name=name,
        status=status,
        started_at=started_at,
        completed_at=datetime.now(timezone.utc),
        summary=summary,
        event_ids=event_ids,
        errors=errors,
    )


def _coverage_summary(
    configured_source: str,
    coverage: object | None,
    collection_result: IngestReport | str | None,
    *,
    enabled: bool,
) -> dict[str, object]:
    diagnostics: dict[str, object] = {}
    if coverage is None:
        status = "unknown"
        reasons = ["No matching coverage record is available for the configured source."]
        count = 0
        config_hash = None
    else:
        status = coverage.status
        reasons = list(coverage.reasons)
        count = coverage.events_in_window
        config_hash = coverage.config_hash
    if isinstance(collection_result, str):
        reasons.append(f"Latest protocol collection failed: {collection_result}")
        status = "unknown" if status == "covered" else status
    elif isinstance(collection_result, IngestReport):
        metadata = collection_result.source_metadata
        diagnostics = {
            "limit_reached": metadata.get("limit_reached") is True,
            "event_limit": metadata.get(
                "event_limit", metadata.get("event_limit_per_channel")
            ),
            "queried_record_count": metadata.get("queried_record_count"),
            "channel_record_counts": metadata.get("channel_record_counts"),
            "unsupported_records": collection_result.unsupported,
            "malformed_records": collection_result.malformed_count,
            "errors": list(collection_result.errors),
            "retention": metadata.get("retention"),
        }
        if collection_result.errors:
            reasons.append("Latest protocol collection reported errors: " + "; ".join(collection_result.errors))
            if status == "covered":
                status = "partial"
        if collection_result.unsupported:
            reasons.append(f"Latest protocol collection skipped {collection_result.unsupported} unsupported record(s).")
            if status == "covered":
                status = "partial"
        if collection_result.malformed_count:
            reasons.append(f"Latest protocol collection skipped {collection_result.malformed_count} malformed record(s).")
            if status == "covered":
                status = "partial"
    return {
        "source": configured_source,
        "event_source": _COLLECTOR_EVENT_SOURCES.get(configured_source, configured_source),
        "enabled": enabled,
        "status": status,
        "events_in_window": count,
        "config_hash": config_hash,
        "reasons": tuple(dict.fromkeys(reasons)),
        "diagnostics": diagnostics,
    }


def _route_subprotocols(
    events: list[Event],
    findings: tuple[Finding, ...],
) -> tuple[SubprotocolResult, ...]:
    result: list[SubprotocolResult] = []
    for spec in _SUBPROTOCOLS:
        selected_events = [
            event for event in events
            if event.category in spec.categories
        ]
        if spec.name == "unexpected-terminal-process":
            selected_events = [
                event for event in selected_events
                if event.image and event.image.replace("/", "\\").rsplit("\\", 1)[-1].casefold() in _TERMINAL_NAMES
            ]
        selected_ids = {event.event_id for event in selected_events}
        matched_findings = [
            finding for finding in findings
            if finding.rule_id in spec.rule_ids
            and (not selected_ids or selected_ids.intersection(finding.evidence))
        ]
        selected = bool(selected_events or matched_findings)
        reason = (
            "Selected from supported event categories and existing deterministic rules."
            if selected
            else "No matching evidence in the requested window; no collector or tool was invoked."
        )
        result.append(SubprotocolResult(
            name=spec.name,
            selected=selected,
            reason=reason,
            event_ids=tuple(event.event_id for event in selected_events[:_EVIDENCE_ID_LIMIT]),
            finding_ids=tuple(finding.rule_id for finding in matched_findings),
        ))
    return tuple(result)


def _finding_fingerprints(
    findings: tuple[Finding, ...],
    events: list[Event],
) -> dict[str, dict[str, object]]:
    event_times = {event.event_id: event.timestamp for event in events}
    records: dict[str, dict[str, object]] = {}
    for finding in findings:
        raw = json.dumps(
            [finding.rule_id, sorted(finding.evidence)],
            separators=(",", ":"),
        )
        fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        timestamps = [event_times[item] for item in finding.evidence if item in event_times]
        records[fingerprint] = {
            "rule_id": finding.rule_id,
            "evidence_count": len(finding.evidence),
            "evidence_time_end": max(timestamps).isoformat() if timestamps else None,
        }
    return records


def _compare_snapshots(
    previous: dict[str, object] | None,
    current: dict[str, object],
    current_fingerprints: dict[str, dict[str, object]],
    window_start: datetime,
) -> tuple[tuple[dict[str, object], ...], str]:
    if previous is None:
        return (), "no prior snapshot"
    if previous.get("schema_version") != _STATE_SCHEMA_VERSION:
        return (), "insufficient: local snapshot schema changed"
    compatibility_fields = (
        ("machine_identity", "host identity differs"),
        ("database_identity", "database identity differs"),
        ("window_hours", "time-window length differs"),
        ("coverage_contract", "source coverage or configuration differs"),
        ("enabled_sources", "enabled source set differs"),
        ("source_config", "collector configuration differs"),
    )
    reasons = [
        reason for key, reason in compatibility_fields
        if previous.get(key) != current.get(key)
    ]
    if reasons:
        return (), "insufficient: " + "; ".join(reasons)
    prior_start = _parse_time(previous.get("window_start"))
    prior_end = _parse_time(previous.get("window_end"))
    current_end = _parse_time(current.get("window_end"))
    if prior_start is None or prior_end is None or current_end is None:
        return (), "insufficient: snapshot window bounds are missing or invalid"
    duration = current_end - window_start
    overlap = min(prior_end, current_end) - max(prior_start, window_start)
    if overlap < duration / 2:
        return (), "insufficient: time windows overlap by less than half their duration"
    prior_raw = previous.get("finding_fingerprints")
    prior = prior_raw if isinstance(prior_raw, dict) else {}
    changes: list[dict[str, object]] = []
    for fingerprint, record in current_fingerprints.items():
        changes.append({
            "fingerprint": fingerprint,
            "rule_id": record["rule_id"],
            "status": "unchanged" if fingerprint in prior else "new",
        })
    for fingerprint, record in prior.items():
        if fingerprint in current_fingerprints or not isinstance(record, dict):
            continue
        last_seen = _parse_time(record.get("evidence_time_end"))
        status = "expired" if last_seen is not None and last_seen < window_start else "missing"
        changes.append({
            "fingerprint": fingerprint,
            "rule_id": record.get("rule_id", "unknown"),
            "status": status,
        })
    return tuple(changes), "compatible"


def _coverage_contract(sources: tuple[dict[str, object], ...]) -> str:
    contract = [
        (
            item.get("source"),
            item.get("event_source"),
            item.get("status"),
            item.get("config_hash"),
            item.get("enabled"),
        )
        for item in sources
    ]
    return hashlib.sha256(json.dumps(contract, sort_keys=True).encode("utf-8")).hexdigest()


def _source_config(query: Query, sources: tuple[str, ...]) -> dict[str, object]:
    return {
        source: query.latest_config_hash(_COLLECTOR_EVENT_SOURCES.get(source, source))
        for source in sources
    }


def _routine_activity(
    events: list[Event],
    routine_events: dict[str, object],
) -> dict[str, object]:
    counts: dict[str, int] = {}
    for event in events:
        key = f"{event.source}/{event.category}"
        counts[key] = counts.get(key, 0) + 1
    return {
        "event_counts_by_source_category": counts,
        "documented_routine_count": len(routine_events),
    }


def _machine_context(now: datetime) -> tuple[str, dict[str, object]]:
    host_material = "\0".join((socket.gethostname(), platform.system(), platform.machine()))
    return _identity_hash(host_material), {
        "os": platform.system(),
        "architecture": platform.machine(),
        "timezone_offset": now.astimezone().strftime("%z"),
        "captured_at": now.isoformat(),
    }


def _identity_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def _read_snapshot(path: Path) -> dict[str, object] | None:
    try:
        if path.stat().st_size > 2_000_000:
            raise ValueError("protocol snapshot exceeds 2 MB")
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(value, dict):
        raise ValueError("protocol snapshot must be a JSON object")
    return value


def _write_snapshot(path: Path, snapshot: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_text(
            json.dumps(_json_value(snapshot), ensure_ascii=True, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        temporary.replace(path)
    finally:
        if temporary.exists():
            temporary.unlink()


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value)
    except ValueError:
        return None
    if result.tzinfo is None:
        return None
    return result.astimezone(timezone.utc)


def _require_utc(value: datetime) -> None:
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError("protocol time must be a UTC timezone-aware datetime")


def _deduplicate(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _json_value(value: object) -> object:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    return value
