from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

from ichnos.collectors.sysmon import ReadResult
from ichnos.ingest import IngestReport, ingest_sysmon
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore


def _event(event_id: str, *, source_event_id: int = 1, category: str = "process_create") -> Event:
    ts = datetime(2026, 10, 22, 12, 0, 0, tzinfo=timezone.utc)
    return Event(
        event_id=event_id,
        timestamp=ts,
        host="HOST1",
        source="sysmon",
        source_event_id=source_event_id,
        category=category,
        process_guid=f"{{{event_id}}}",
        image="cmd.exe",
        command_line="cmd /c echo hi",
        user="CORP\\alice",
        raw=f"<Event>{event_id}</Event>",
    )


def test_add_new_counts_inserted_and_duplicates() -> None:
    store = SQLiteStore()
    first = _event("a")
    second = _event("b")
    duplicate = _event("a")

    inserted, duplicates = store.add_new([first, second, duplicate])

    assert (inserted, duplicates) == (2, 1)
    assert store.get("a") == first
    assert store.get("b") == second

    inserted_again, duplicates_again = store.add_new([first, second, duplicate])
    assert (inserted_again, duplicates_again) == (0, 3)


def test_ingest_sysmon_returns_report_and_uses_store() -> None:
    store = SQLiteStore()
    first = _event("one", source_event_id=1)
    second = _event("two", source_event_id=3, category="network_connect")
    result = ReadResult(
        events=[first, second],
        unsupported=1,
        malformed=["bad xml", "bad xml 2", "bad xml 3", "bad xml 4", "bad xml 5", "bad xml 6"],
    )

    with patch("ichnos.ingest.read_sysmon_events", return_value=result):
        report = ingest_sysmon(store, max_events=25)

    assert isinstance(report, IngestReport)
    assert report.inserted == 2
    assert report.duplicates == 0
    assert report.unsupported == 1
    assert report.malformed_count == 6
    assert report.malformed_samples == [
        "bad xml",
        "bad xml 2",
        "bad xml 3",
        "bad xml 4",
        "bad xml 5",
    ]
    assert store.get("one") == first
    assert store.get("two") == second
