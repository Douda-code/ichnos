from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import PureWindowsPath

from ichnos.collectors.download_tags import read_download_tags
from ichnos.config import Settings
from ichnos.coverage import coverage_for_window
from ichnos.findings.engine import run_investigation
from ichnos.findings.models import Anchor, InvestigationResult
from ichnos.findings.render import render_investigation
from ichnos.file_metadata import extract_file_metadata
from ichnos.live import snapshot_connections, snapshot_processes, snapshot_startup_items
from ichnos.query.api import ProcessNode, Query
from ichnos.sanitize import clean_text, normalize_image
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.targeted import build_targeted_event, hash_file, signature_check, yara_scan
from ichnos.tools.spec import ParamSpec, ToolResult, ToolSpec

MAX_ITEMS = 200
MAX_DETAIL_FIELDS = 20
_WINDOW_PARAMS = (
    ParamSpec("start", "datetime", True),
    ParamSpec("end", "datetime", True),
)
_PROCESS_PARAM = (ParamSpec("process_guid", "str", True, max_len=500),)
_LIST_LIMIT = ParamSpec("limit", "int", False, min=1, max=MAX_ITEMS)


def _one(name: str, kind: str = "str", required: bool = True, **bounds: object) -> ParamSpec:
    return ParamSpec(name, kind, required, **bounds)  # type: ignore[arg-type]


TOOLS: dict[str, ToolSpec] = {
    "events_in_window": ToolSpec(
        "events_in_window", "Read recorded events in a UTC time window.", 0, "window", True, "low",
        (*_WINDOW_PARAMS, _one("category", required=False, max_len=100), _LIST_LIMIT), True,
        "Returns selected stored event fields; raw XML is never included.",
    ),
    "events_for_process": ToolSpec(
        "events_for_process", "Read recorded events associated with a process GUID.", 0, "process", True, "low",
        (*_PROCESS_PARAM, _LIST_LIMIT), True, "Process activity and command names can be sensitive.",
    ),
    "ancestors": ToolSpec(
        "ancestors", "Read recorded parent process events.", 0, "process", True, "low",
        (*_PROCESS_PARAM, _LIST_LIMIT), True, "Process lineage can reveal user activity.",
    ),
    "process_tree": ToolSpec(
        "process_tree", "Read a bounded recorded process tree.", 0, "process", True, "low",
        _PROCESS_PARAM, True, "Process lineage can reveal user activity.",
    ),
    "process_end": ToolSpec(
        "process_end", "Read the earliest recorded termination for a process GUID.", 0, "process", True, "low",
        _PROCESS_PARAM, True, "No recorded termination does not establish that a process is still running.",
    ),
    "events_for_file": ToolSpec(
        "events_for_file", "Pivot to recorded events referencing a file path, filename, or hash.", 0, "file", True, "low",
        (_one("path", required=False, max_len=1000), _one("file_hash", required=False, max_len=128), _one("start", "datetime", required=False), _one("end", "datetime", required=False), _LIST_LIMIT),
        True, "File paths and names can identify user documents.",
    ),
    "events_for_program": ToolSpec(
        "events_for_program", "Pivot to recorded events matching a program filename in a UTC window.", 0, "window", True, "low",
        (_one("program", max_len=260), *_WINDOW_PARAMS, _LIST_LIMIT),
        True, "Program-name matching is weaker than process-GUID attribution.",
    ),
    "events_for_destination": ToolSpec(
        "events_for_destination", "Pivot to network, DNS, or WFP events matching a destination host/IP or port.", 0, "window", True, "low",
        (_one("destination", required=False, max_len=260), _one("port", "int", required=False, min=1, max=65535), *_WINDOW_PARAMS, _LIST_LIMIT),
        True, "Shows connection metadata only; raw XML is never included.",
    ),
    "coverage": ToolSpec(
        "coverage", "Summarize recorder coverage for a UTC time window.", 0, "window", True, "low",
        _WINDOW_PARAMS, True, "Reports source limits without interpreting event content.",
    ),
    "investigate_window": ToolSpec(
        "investigate_window", "Run deterministic findings rules over a UTC time window.", 0, "window", True, "low",
        _WINDOW_PARAMS, True, "Uses stored evidence and does not include raw XML.",
    ),
    "live_processes": ToolSpec("live_processes", "Inspect a bounded live process snapshot.", 1, "none", True, "medium", (_LIST_LIMIT,), True, "Inspects active process names, IDs, executable paths, and users at snapshot time."),
    "live_connections": ToolSpec("live_connections", "Inspect a bounded live connection snapshot.", 1, "none", True, "medium", (_LIST_LIMIT,), True, "Inspects active network endpoints, listeners, and owning processes at snapshot time."),
    "startup_items": ToolSpec("startup_items", "Inspect current startup entries.", 1, "none", True, "medium", (_LIST_LIMIT,), True, "Reads system and user startup configuration without executing entries."),
    "scan_download_tags": ToolSpec("scan_download_tags", "Read origin metadata from eligible downloaded files.", 1, "file", True, "medium", (_LIST_LIMIT,), True, "Inspects file names and Zone.Identifier metadata in the configured Downloads folder without reading target contents."),
    "hash_file": ToolSpec("hash_file", "Calculate a hash for one named file.", 2, "file", True, "low", (_one("path", max_len=1000),), True, "Reads the named file contents to calculate its SHA-256 hash."),
    "signature_check": ToolSpec("signature_check", "Inspect the signature of one named file.", 2, "file", True, "medium", (_one("path", max_len=1000),), True, "Hashes the named file and inspects its Authenticode signer identity."),
    "yara_scan": ToolSpec("yara_scan", "Scan one named file with an installed rule set.", 2, "file", True, "high", (_one("path", max_len=1000), _one("rule_path", required=False, max_len=1000)), True, "Hashes and scans the named file with a configured YARA rule file, returning matching rule names only."),
    "file_metadata": ToolSpec("file_metadata", "Extract bounded metadata from one named PE or OOXML file.", 2, "file", True, "low", (_one("path", max_len=1000),), True, "Reads one named local file; PE/OOXML metadata can contain private document context, and no network access is used."),
    "quarantine_file": ToolSpec("quarantine_file", "Move one named file into quarantine.", 3, "file", False, "medium", (_one("path", max_len=1000),), False, "Would change the named file's location and access."),
    "end_process": ToolSpec("end_process", "End one named process by process ID.", 3, "process", False, "low", (_one("pid", "int", min=1, max=2**31 - 1),), False, "Would stop a running process and alter system state."),
}


def _bound(value: str) -> str:
    return clean_text(value)


def _safe_metadata(value: object, depth: int = 0) -> object:
    if depth >= 5:
        return "[depth limited]"
    if isinstance(value, dict):
        return {
            _bound(str(key))[:80]: _safe_metadata(item, depth + 1)
            for key, item in list(value.items())[:MAX_ITEMS]
            if str(key).casefold() not in {"raw", "raw_xml"}
        }
    if isinstance(value, (list, tuple)):
        return [_safe_metadata(item, depth + 1) for item in value[:MAX_ITEMS]]
    if isinstance(value, str):
        return _bound(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _bound(str(value))


def _event_dict(event: Event) -> dict[str, object]:
    image = _image_name(event.image)
    command_name = _command_name(event.command_line)
    detail_items = sorted(event.details.items(), key=lambda pair: str(pair[0]))
    details = {
        _bound(str(key))[:200]: _bound(str(value))
        for key, value in detail_items[:MAX_DETAIL_FIELDS]
        if value is not None and str(key).casefold() != "raw"
    }
    return {
        "event_id": _bound(event.event_id),
        "timestamp": _utc_text(event.timestamp),
        "category": _bound(event.category),
        "source": _bound(event.source),
        "image": _bound(image) if image else None,
        "command_name": _bound(command_name) if command_name else None,
        "user": _bound(event.user) if event.user else None,
        "details": details,
    }


def _image_name(image: str | None) -> str | None:
    normalized = normalize_image(image)
    return PureWindowsPath(normalized).name if normalized else None


def _command_name(command_line: str | None) -> str | None:
    if not command_line:
        return None
    command = command_line.strip()
    if command.startswith('"'):
        token = command[1:].split('"', 1)[0]
    else:
        token = command.split(None, 1)[0]
    return PureWindowsPath(token).name or token


def _utc_text(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _event_list(events: list[Event], limit: int = MAX_ITEMS) -> tuple[dict[str, object], bool]:
    cap = min(MAX_ITEMS, limit)
    selected = events[:cap]
    return {
        "items": [_event_dict(item) for item in selected]
    }, len(events) > cap or any(len(item.details) > MAX_DETAIL_FIELDS for item in selected)


def _window_params(params: dict[str, object]) -> tuple[datetime, datetime]:
    return params["start"], params["end"]  # type: ignore[return-value]


def _events_in_window(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    start, end = _window_params(params)
    events = query.events_in_window(start, end, params.get("category"))  # type: ignore[arg-type]
    return _event_list(events, int(params.get("limit", MAX_ITEMS)))


def _events_for_process(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    return _event_list(query.events_for_process(str(params["process_guid"])), int(params.get("limit", MAX_ITEMS)))


def _ancestors(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    return _event_list(query.ancestors(str(params["process_guid"])), int(params.get("limit", MAX_ITEMS)))


def _process_tree(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    tree = query.process_tree(str(params["process_guid"]))
    count = 0
    truncated = False

    def serialize(node: ProcessNode | None) -> dict[str, object] | None:
        nonlocal count, truncated
        if node is None:
            return None
        if count >= MAX_ITEMS:
            truncated = True
            return None
        count += 1
        truncated |= len(node.event.details) > MAX_DETAIL_FIELDS
        children: list[object] = []
        for child in node.children:
            if count >= MAX_ITEMS:
                truncated = True
                break
            child_item = serialize(child)
            if child_item is not None:
                children.append(child_item)
        return {"event": _event_dict(node.event), "children": children}

    return {"tree": serialize(tree)}, truncated


def _process_end(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    event = query.process_end(str(params["process_guid"]))
    return {"event": _event_dict(event) if event else None}, bool(event and len(event.details) > MAX_DETAIL_FIELDS)


def _events_for_file(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    events = query.events_for_file(
        path=params.get("path"),  # type: ignore[arg-type]
        file_hash=params.get("file_hash"),  # type: ignore[arg-type]
        start=params.get("start"),  # type: ignore[arg-type]
        end=params.get("end"),  # type: ignore[arg-type]
    )
    return _event_list(events, int(params.get("limit", MAX_ITEMS)))


def _events_for_program(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    start, end = _window_params(params)
    events = query.events_for_program(str(params["program"]), start, end)
    return _event_list(events, int(params.get("limit", MAX_ITEMS)))


def _events_for_destination(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    start, end = _window_params(params)
    events = query.events_for_destination(
        destination=params.get("destination"),  # type: ignore[arg-type]
        port=params.get("port"),  # type: ignore[arg-type]
        start=start,
        end=end,
    )
    return _event_list(events, int(params.get("limit", MAX_ITEMS)))


def _coverage(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    start, end = _window_params(params)
    report = coverage_for_window(query, start, end)
    truncated = False
    sources = []
    for source in report.sources:
        events = list(source.events_of_interest)
        truncated |= len(events) > MAX_ITEMS or any(len(event.details) > MAX_DETAIL_FIELDS for event in events[:MAX_ITEMS])
        reasons = list(source.reasons)
        truncated |= len(reasons) > MAX_ITEMS
        sources.append({
            "source": source.source,
            "events_in_window": source.events_in_window,
            "oldest_stored": _utc_text(source.oldest_stored) if source.oldest_stored else None,
            "newest_stored": _utc_text(source.newest_stored) if source.newest_stored else None,
            "status": source.status,
            "successful_runs": source.successful_runs,
            "failed_runs": source.failed_runs,
            "last_successful_run": _utc_text(source.last_successful_run) if source.last_successful_run else None,
            "recording_intervals": [
                {"start": _utc_text(interval_start), "end": _utc_text(interval_end)}
                for interval_start, interval_end in source.recording_intervals[:MAX_ITEMS]
            ],
            "reasons": [_bound(reason) for reason in reasons[:MAX_ITEMS]],
            "config_hash": source.config_hash,
            "source_metadata": _safe_metadata(source.source_metadata),
            "events_of_interest": [_event_dict(event) for event in events[:MAX_ITEMS]],
        })
    notes = [_bound(note) for note in report.category_notes[:MAX_ITEMS]]
    return {"start": _utc_text(start), "end": _utc_text(end), "sources": sources, "category_notes": notes}, truncated


def _investigate_window(query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    start, end = _window_params(params)
    result = run_investigation(query, Anchor("window", None, start, end))
    findings = result.findings[:MAX_ITEMS]
    checks = result.checks[:MAX_ITEMS]
    truncated = len(result.findings) > MAX_ITEMS or len(result.checks) > MAX_ITEMS
    for finding in findings:
        truncated |= any(len(values) > MAX_ITEMS for values in (
            finding.evidence,
            finding.benign_alternatives,
            finding.required_sources,
        ))
    for check in checks:
        truncated |= len(check.coverage_reasons) > MAX_ITEMS
    truncated |= len(result.coverage_caveats) > MAX_ITEMS
    return {
        "outcome": result.outcome,
        "findings": [
            {
                "rule_id": _bound(finding.rule_id),
                "claim": _bound(finding.claim),
                "evidence": [_bound(item) for item in finding.evidence[:MAX_ITEMS]],
                "strength": finding.strength,
                "benign_alternatives": [_bound(item) for item in finding.benign_alternatives[:MAX_ITEMS]],
                "required_sources": list(finding.required_sources[:MAX_ITEMS]),
                "coverage_status": finding.coverage_status,
                "needed_followup": _bound(finding.needed_followup),
                "routine_note": _bound(finding.routine_note) if finding.routine_note else None,
            }
            for finding in findings
        ],
        "checks": [
            {
                "rule_id": _bound(check.rule_id),
                "checked": _bound(check.checked),
                "found": check.found,
                "coverage_status": check.coverage_status,
                "coverage_reasons": [_bound(reason) for reason in check.coverage_reasons[:MAX_ITEMS]],
            }
            for check in checks
        ],
        "coverage_caveats": [_bound(item) for item in result.coverage_caveats[:MAX_ITEMS]],
    }, truncated


def _live_processes(_query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    data = snapshot_processes(limit=int(params.get("limit", MAX_ITEMS)))
    return data, bool(data.pop("truncated", False))


def _live_connections(_query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    data = snapshot_connections(limit=int(params.get("limit", MAX_ITEMS)))
    return data, bool(data.pop("truncated", False))


def _startup_items(_query: Query, params: dict[str, object]) -> tuple[dict[str, object], bool]:
    data = snapshot_startup_items(limit=int(params.get("limit", MAX_ITEMS)))
    return data, bool(data.pop("truncated", False))


def _scan_download_tags(
    store: SQLiteStore,
    settings: Settings,
    params: dict[str, object],
) -> tuple[dict[str, object], bool]:
    if settings.downloads_root is None:
        raise ValueError("downloads_root is not configured")
    limit = min(MAX_ITEMS, int(params.get("limit", MAX_ITEMS)))
    result = read_download_tags(str(settings.downloads_root), max_files=settings.max_events)
    inserted, duplicates = store.add_new(result.events)
    selected = result.events[:limit]
    truncated = len(result.events) > limit or any(len(ev.details) > MAX_DETAIL_FIELDS for ev in selected)
    return {
        "items": [_event_dict(ev) for ev in selected],
        "scanned": result.scanned,
        "tagged": result.tagged,
        "inserted": inserted,
        "duplicates": duplicates,
        "skipped_by_extension": result.skipped_by_extension,
        "errors": [_bound(err) for err in result.errors[:MAX_ITEMS]],
    }, truncated


def _hash_file(
    store: SQLiteStore,
    _settings: Settings,
    params: dict[str, object],
) -> tuple[dict[str, object], bool]:
    data = hash_file(str(params["path"]))
    store.add_new([build_targeted_event(data)])
    return data, False


def _signature_check(
    store: SQLiteStore,
    _settings: Settings,
    params: dict[str, object],
) -> tuple[dict[str, object], bool]:
    data = signature_check(str(params["path"]))
    store.add_new([build_targeted_event(data)])
    return data, False


def _yara_scan(
    store: SQLiteStore,
    settings: Settings,
    params: dict[str, object],
) -> tuple[dict[str, object], bool]:
    raw_rule = params.get("rule_path")
    rule_path = str(raw_rule) if raw_rule else (str(settings.yara_rules_path) if settings.yara_rules_path else None)
    data, truncated = yara_scan(str(params["path"]), rule_path=rule_path)
    store.add_new([build_targeted_event(data)])
    return data, truncated


def _file_metadata(
    store: SQLiteStore,
    _settings: Settings,
    params: dict[str, object],
) -> tuple[dict[str, object], bool]:
    data = extract_file_metadata(str(params["path"]))
    store.add_new([build_targeted_event(data)])
    return data, False


HANDLERS: dict[str, Callable[[Query, dict[str, object]], tuple[dict[str, object], bool]]] = {
    "events_in_window": _events_in_window,
    "events_for_process": _events_for_process,
    "ancestors": _ancestors,
    "process_tree": _process_tree,
    "process_end": _process_end,
    "events_for_file": _events_for_file,
    "events_for_program": _events_for_program,
    "events_for_destination": _events_for_destination,
    "coverage": _coverage,
    "investigate_window": _investigate_window,
    "live_processes": _live_processes,
    "live_connections": _live_connections,
    "startup_items": _startup_items,
}

CONTEXT_HANDLERS: dict[str, Callable[[SQLiteStore, Settings, dict[str, object]], tuple[dict[str, object], bool]]] = {
    "scan_download_tags": _scan_download_tags,
    "hash_file": _hash_file,
    "signature_check": _signature_check,
    "yara_scan": _yara_scan,
    "file_metadata": _file_metadata,
}
