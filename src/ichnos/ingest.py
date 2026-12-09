from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ichnos.collectors.defender import read_defender_events
from ichnos.collectors.download_tags import read_download_tags
from ichnos.collectors.scheduled_tasks import read_scheduled_task_events
from ichnos.collectors.services import read_service_events
from ichnos.collectors.sysmon import ReadResult, read_sysmon_events
from ichnos.collectors.wfp import read_wfp_events
from ichnos.collectors.winlog import read_winlog_events
from ichnos.config import Settings
from ichnos.store.sqlite_store import SQLiteStore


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


def ingest_sysmon(store: SQLiteStore, max_events: int = 1000) -> IngestReport:
    """Ingest Sysmon output into the store, reporting what was accepted or skipped.

    The store handles the actual deduplication semantics. This function is kept
    intentionally thin so callers can treat the reader and the database as the only
    moving parts.
    """
    result: ReadResult = read_sysmon_events(max_events=max_events)
    inserted, duplicates = store.add_new(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=result.unsupported,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
    )


def ingest_defender(store: SQLiteStore, max_events: int = 1000) -> IngestReport:
    """Ingest Defender output into the store, reporting what was accepted or skipped."""
    result: ReadResult = read_defender_events(max_events=max_events)
    inserted, duplicates = store.add_new(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=result.unsupported,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
    )


def ingest_download_tags(store: SQLiteStore, root: str, **kwargs: Any) -> IngestReport:
    """Read download tags from a folder and insert deterministic events."""
    result = read_download_tags(root, **kwargs)
    inserted, duplicates = store.add_new(result.events)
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
    )


def ingest_winlog(store: SQLiteStore, max_events: int = 500) -> IngestReport:
    """Ingest narrowly queried Windows log-clear records."""
    result: ReadResult = read_winlog_events(max_events=max_events)
    inserted, duplicates = store.add_new(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=result.unsupported,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
    )


def ingest_services(store: SQLiteStore, max_events: int = 1000) -> IngestReport:
    """Enumerate Windows services in read-only mode and store changed/new entries."""
    result = read_service_events(max_events=max_events)
    inserted, duplicates = store.add_new(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=0,
        malformed_count=0,
        malformed_samples=[],
        scanned=result.enumerated,
        errors=result.errors,
    )


def ingest_scheduled_tasks(store: SQLiteStore, max_events: int = 1000) -> IngestReport:
    """Enumerate Windows scheduled tasks in read-only mode and store changed/new entries."""
    result = read_scheduled_task_events(max_events=max_events)
    inserted, duplicates = store.add_new(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=0,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
        scanned=result.enumerated,
        errors=result.errors,
    )


def ingest_wfp(store: SQLiteStore, max_events: int = 500, *, opt_in: bool = False) -> IngestReport:
    """Ingest Security 5156/5154 Filtering Platform records when explicitly opted in."""
    result = read_wfp_events(max_events=max_events, opt_in=opt_in)
    inserted, duplicates = store.add_new(result.events)
    return IngestReport(
        inserted=inserted,
        duplicates=duplicates,
        unsupported=result.unsupported,
        malformed_count=len(result.malformed),
        malformed_samples=result.malformed[:5],
        errors=result.errors,
    )


def ingest_all(store: SQLiteStore, settings: Settings) -> dict[str, IngestReport | str]:
    """Run each enabled collector independently so one failure cannot stop others."""
    from ichnos.collectors.registry import COLLECTORS

    results: dict[str, IngestReport | str] = {}
    for source in settings.enabled_sources:
        try:
            spec = COLLECTORS.get(source)
            if spec is None:
                results[source] = f"Unknown collector source: {source}"
                continue
            results[source] = spec.ingest(store, settings)
        except Exception as exc:
            results[source] = str(exc) or type(exc).__name__
    return results
