from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ichnos.collectors.defender import read_defender_events
from ichnos.collectors.download_tags import read_download_tags
from ichnos.collectors.scheduled_tasks import read_scheduled_task_events
from ichnos.collectors.services import read_service_events
from ichnos.collectors.eventlog import read_oldest_channel_record
from ichnos.collectors.sysmon import ReadResult, read_sysmon_config_summary, read_sysmon_events
from ichnos.collectors.windows_telemetry import (
    read_powershell_events,
    read_security_events,
    read_system_events,
    source_metadata as windows_source_metadata,
)
from ichnos.collectors.wfp import read_wfp_events
from ichnos.collectors.winlog import read_winlog_events
from ichnos.config import Settings
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore

_COLLECTOR_TO_EVENT_SOURCE = {
    "sysmon": "sysmon",
    "defender": "defender",
    "winlog": "windows_eventlog",
    "download_tags": "zone_identifier",
    "services": "windows_services",
    "scheduled_tasks": "scheduled_tasks",
    "filtering_platform": "windows_wfp",
    "powershell": "powershell_operational",
    "windows_security": "windows_security",
    "windows_system": "windows_system",
}


def _event_bounds(events: list[Event]) -> tuple[datetime | None, datetime | None]:
    if not events:
        return None, None
    return min(e.timestamp for e in events), max(e.timestamp for e in events)


def _observed_ids(events: list[Event]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in events:
        key = str(event.source_event_id)
        counts[key] = counts.get(key, 0) + 1
    return counts


def _saved_bookmarks(store: SQLiteStore, source: str) -> dict[str, int]:
    bookmarks: dict[str, int] = {}
    for run in store.collection_runs(source, limit=500):
        metadata = run.get("source_metadata")
        values = metadata.get("bookmarks") if isinstance(metadata, dict) else None
        if not isinstance(values, dict):
            continue
        for channel, record_id in values.items():
            if (
                isinstance(channel, str)
                and isinstance(record_id, int)
                and not isinstance(record_id, bool)
                and record_id >= 0
            ):
                bookmarks.setdefault(channel, record_id)
    return bookmarks


def _resume_bookmark(
    store: SQLiteStore,
    source: str,
    channel: str,
    current_retention: object,
) -> int:
    current_oldest = _retained_record_ids(current_retention).get(channel)
    saved_bookmark = _saved_bookmarks(store, source).get(channel, 0)
    previous_oldest = _saved_retained_ids(store, source).get(channel)
    if (
        current_oldest is not None
        and previous_oldest is not None
        and current_oldest < previous_oldest
    ):
        return max(0, current_oldest - 1)
    return saved_bookmark


def _retained_record_ids(retention: object) -> dict[str, int]:
    records = retention if isinstance(retention, list) else [retention]
    retained: dict[str, int] = {}
    for item in records:
        if not isinstance(item, dict):
            continue
        record_id = item.get("oldest_record_id")
        item_channel = item.get("channel")
        if (
            isinstance(item_channel, str)
            and item.get("status") == "known"
            and isinstance(record_id, int)
            and not isinstance(record_id, bool)
            and record_id >= 0
        ):
            retained[item_channel] = record_id
    return retained


def _saved_retained_ids(store: SQLiteStore, source: str) -> dict[str, int]:
    retained: dict[str, int] = {}
    for run in store.collection_runs(source, limit=500):
        metadata = run.get("source_metadata")
        values = _retained_record_ids(
            metadata.get("retention") if isinstance(metadata, dict) else None
        )
        for channel, record_id in values.items():
            retained.setdefault(channel, record_id)
    return retained


def _merge_bookmarks(
    store: SQLiteStore,
    source: str,
    metadata: dict[str, object],
) -> dict[str, object]:
    bookmarks = _saved_bookmarks(store, source)
    previous_retention = _saved_retained_ids(store, source)
    for channel, current_oldest in _retained_record_ids(metadata.get("retention")).items():
        previous_oldest = previous_retention.get(channel)
        if previous_oldest is not None and current_oldest < previous_oldest:
            bookmarks[channel] = max(0, current_oldest - 1)
    observed = metadata.get("bookmarks")
    if isinstance(observed, dict):
        for channel, record_id in observed.items():
            if (
                isinstance(channel, str)
                and isinstance(record_id, int)
                and not isinstance(record_id, bool)
                and record_id >= 0
            ):
                bookmarks[channel] = max(bookmarks.get(channel, 0), record_id)
    return {**metadata, "bookmarks": bookmarks}


@dataclass(frozen=True)
class IngestReport:
    inserted: int
    duplicates: int
    unsupported: int
    malformed_count: int
    malformed_samples: list[str]
    scanned: int = 0
    tagged: int = 0
    skipped_by_extension: int = 0
    errors: list[str] = field(default_factory=list)
    config_hash: str | None = None
    oldest_available: datetime | None = None
    newest_available: datetime | None = None
    source_metadata: dict[str, object] = field(default_factory=dict)
    recording_start: datetime | None = None
    recording_end: datetime | None = None


def ingest_sysmon(store: SQLiteStore, max_events: int = 1000) -> IngestReport:
    """Ingest Sysmon output into the store, reporting what was accepted or skipped.

    The store handles the actual deduplication semantics. This function is kept
    intentionally thin so callers can treat the reader and the database as the only
    moving parts.
    """
    channel = "Microsoft-Windows-Sysmon/Operational"
    retention = read_oldest_channel_record(channel)
    bookmark = _resume_bookmark(store, "sysmon", channel, retention)
    result: ReadResult = read_sysmon_events(
        max_events=max_events,
        after_record_id=bookmark,
    )
    inserted, duplicates = store.add_new(result.events)
    oldest, newest = _event_bounds(result.events)
    config_summary = read_sysmon_config_summary()
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=result.unsupported,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
        config_hash=str(config_summary["config_hash"]) if config_summary and config_summary.get("config_hash") else None,
        oldest_available=oldest,
        newest_available=newest,
        source_metadata={
            "retention": retention,
            "sysmon_config": config_summary or {"status": "unknown", "reason": "active config summary unavailable"},
            "observed_event_ids": _observed_ids(result.events),
            "event_count": len(result.events),
            **_merge_bookmarks(store, "sysmon", {"retention": retention, **result.metadata}),
        },
    )


def ingest_defender(store: SQLiteStore, max_events: int = 1000) -> IngestReport:
    """Ingest Defender output into the store, reporting what was accepted or skipped."""
    channel = "Microsoft-Windows-Windows Defender/Operational"
    retention = read_oldest_channel_record(channel)
    bookmark = _resume_bookmark(store, "defender", channel, retention)
    result: ReadResult = read_defender_events(
        max_events=max_events,
        after_record_id=bookmark,
    )
    inserted, duplicates = store.add_new(result.events)
    oldest, newest = _event_bounds(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=result.unsupported,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
        oldest_available=oldest,
        newest_available=newest,
        source_metadata={
            "retention": retention,
            "observed_event_ids": _observed_ids(result.events),
            "event_count": len(result.events),
            **_merge_bookmarks(store, "defender", {"retention": retention, **result.metadata}),
        },
    )


def ingest_download_tags(store: SQLiteStore, root: str, **kwargs: Any) -> IngestReport:
    """Read download tags from a folder and insert deterministic events."""
    result = read_download_tags(root, **kwargs)
    inserted, duplicates = store.add_new(result.events)
    oldest, newest = _event_bounds(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=0,
        malformed_count=0,
        malformed_samples=[],
        scanned=result.scanned,
        tagged=result.tagged,
        skipped_by_extension=result.skipped_by_extension,
        errors=result.errors,
        oldest_available=oldest,
        newest_available=newest,
    )


def ingest_winlog(store: SQLiteStore, max_events: int = 500) -> IngestReport:
    """Ingest narrowly queried Windows log-clear records."""
    retention = [read_oldest_channel_record(channel) for channel in ("Security", "System")]
    bookmarks = {
        channel: _resume_bookmark(store, "windows_eventlog", channel, retention)
        for channel in ("Security", "System")
    }
    result: ReadResult = read_winlog_events(
        max_events=max_events,
        bookmarks=bookmarks,
    )
    inserted, duplicates = store.add_new(result.events)
    oldest, newest = _event_bounds(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=result.unsupported,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
        oldest_available=oldest,
        newest_available=newest,
        source_metadata={
            "retention": retention,
            "observed_event_ids": _observed_ids(result.events),
            "event_count": len(result.events),
            **_merge_bookmarks(store, "windows_eventlog", {"retention": retention, **result.metadata}),
        },
        errors=list(result.metadata.get("channel_errors", [])),
    )


def _ingest_event_source(
    store: SQLiteStore,
    reader: Any,
    source: str,
    max_events: int,
) -> IngestReport:
    channel = {
        "powershell_operational": "Microsoft-Windows-PowerShell/Operational",
        "windows_security": "Security",
        "windows_system": "System",
    }[source]
    source_metadata = windows_source_metadata(source)
    bookmark = _resume_bookmark(
        store,
        source,
        channel,
        source_metadata.get("retention"),
    )
    result: ReadResult = reader(
        max_events=max_events,
        after_record_id=bookmark,
    )
    inserted, duplicates = store.add_new(result.events)
    oldest, newest = _event_bounds(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=result.unsupported,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
        oldest_available=oldest,
        newest_available=newest,
        source_metadata={
            **source_metadata,
            "observed_event_ids": _observed_ids(result.events),
            **_merge_bookmarks(store, source, {**source_metadata, **result.metadata}),
        },
    )


def ingest_powershell(store: SQLiteStore, max_events: int = 500) -> IngestReport:
    return _ingest_event_source(store, read_powershell_events, "powershell_operational", max_events)


def ingest_windows_security(store: SQLiteStore, max_events: int = 500) -> IngestReport:
    return _ingest_event_source(store, read_security_events, "windows_security", max_events)


def ingest_windows_system(store: SQLiteStore, max_events: int = 500) -> IngestReport:
    return _ingest_event_source(store, read_system_events, "windows_system", max_events)


def ingest_services(store: SQLiteStore, max_events: int = 1000) -> IngestReport:
    """Enumerate Windows services in read-only mode and store changed/new entries."""
    result = read_service_events(max_events=max_events)
    inserted, duplicates = store.add_new(result.events)
    oldest, newest = _event_bounds(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=0,
        malformed_count=0,
        malformed_samples=[],
        scanned=result.enumerated,
        errors=result.errors,
        oldest_available=oldest,
        newest_available=newest,
    )


def ingest_scheduled_tasks(store: SQLiteStore, max_events: int = 1000) -> IngestReport:
    """Enumerate Windows scheduled tasks in read-only mode and store changed/new entries."""
    result = read_scheduled_task_events(max_events=max_events)
    inserted, duplicates = store.add_new(result.events)
    oldest, newest = _event_bounds(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=0,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
        scanned=result.enumerated,
        errors=result.errors,
        oldest_available=oldest,
        newest_available=newest,
    )


def ingest_wfp(store: SQLiteStore, max_events: int = 500, *, opt_in: bool = False) -> IngestReport:
    """Ingest Security 5156/5154 Filtering Platform records when explicitly opted in."""
    retention = read_oldest_channel_record("Security")
    bookmark = _resume_bookmark(store, "windows_wfp", "Security", retention)
    result = read_wfp_events(
        max_events=max_events,
        opt_in=opt_in,
        after_record_id=bookmark,
    )
    inserted, duplicates = store.add_new(result.events)
    oldest, newest = _event_bounds(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=result.unsupported,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
        errors=result.errors,
        oldest_available=oldest,
        newest_available=newest,
        source_metadata=_merge_bookmarks(
            store,
            "windows_wfp",
            {
                "retention": retention,
                "bookmarks": result.bookmarks,
                "limit_reached": len(result.events) >= max_events,
            },
        ),
    )


def ingest_all(store: SQLiteStore, settings: Settings) -> dict[str, IngestReport | str]:
    with store.collection_lock():
        return _ingest_all_locked(store, settings)


def _ingest_all_locked(store: SQLiteStore, settings: Settings) -> dict[str, IngestReport | str]:
    """Run each enabled collector independently and record collection-run metadata."""
    from ichnos.collectors.registry import COLLECTORS

    results: dict[str, IngestReport | str] = {}
    for source in settings.enabled_sources:
        started_at = datetime.now(timezone.utc)
        event_source = _COLLECTOR_TO_EVENT_SOURCE.get(source, source)
        try:
            spec = COLLECTORS.get(source)
            if spec is None:
                err = f"Unknown collector source: {source}"
                results[source] = err
                completed_at = datetime.now(timezone.utc)
                store.record_collection_run(
                    source=event_source,
                    collected_at=started_at,
                    oldest_available=None,
                    newest_available=None,
                    config_hash=None,
                    inserted=0,
                    duplicates=0,
                    errors=[err],
                    started_at=started_at,
                    completed_at=completed_at,
                    status="failed",
                )
                continue
            report = spec.ingest(store, settings)
            completed_at = datetime.now(timezone.utc)
            results[source] = report
            store.record_collection_run(
                source=event_source,
                collected_at=started_at,
                oldest_available=report.oldest_available,
                newest_available=report.newest_available,
                config_hash=report.config_hash,
                inserted=report.inserted,
                duplicates=report.duplicates,
                errors=report.errors,
                started_at=started_at,
                completed_at=completed_at,
                recording_start=(
                    report.recording_start
                    or report.oldest_available
                    or started_at
                ),
                recording_end=(
                    report.recording_end
                    or report.newest_available
                    or completed_at
                ),
                status="failed" if report.errors else "success",
                source_metadata=report.source_metadata,
            )
        except Exception as exc:
            err = str(exc) or type(exc).__name__
            completed_at = datetime.now(timezone.utc)
            results[source] = err
            store.record_collection_run(
                source=event_source,
                collected_at=started_at,
                oldest_available=None,
                newest_available=None,
                config_hash=None,
                inserted=0,
                duplicates=0,
                errors=[err],
                started_at=started_at,
                completed_at=completed_at,
                status="failed",
            )
    return results
