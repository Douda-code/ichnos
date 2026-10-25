from __future__ import annotations

from dataclasses import dataclass

from ichnos.collectors.defender import read_defender_events
from ichnos.collectors.sysmon import ReadResult, read_sysmon_events
from ichnos.store.sqlite_store import SQLiteStore


@dataclass(frozen=True)
class IngestReport:
    inserted: int
    duplicates: int
    unsupported: int
    malformed_count: int
    malformed_samples: list[str]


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
