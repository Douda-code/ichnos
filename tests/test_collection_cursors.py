from __future__ import annotations

from datetime import datetime, timezone

from ichnos.collectors.sysmon import ReadResult
from ichnos.ingest import ingest_sysmon
from ichnos.store.sqlite_store import SQLiteStore


NOW = datetime(2026, 12, 27, 3, 0, tzinfo=timezone.utc)
CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def test_sysmon_collection_resumes_from_durable_bookmark(monkeypatch) -> None:
    observed: list[int] = []

    def read_events(*, max_events: int, after_record_id: int):
        observed.append(after_record_id)
        return ReadResult(
            events=[],
            unsupported=0,
            malformed=[],
            metadata={
                "limit_reached": True,
                "bookmarks": {CHANNEL: after_record_id + 25},
            },
        )

    monkeypatch.setattr("ichnos.ingest.read_sysmon_events", read_events)
    monkeypatch.setattr("ichnos.ingest.read_sysmon_config_summary", lambda: None)
    monkeypatch.setattr(
        "ichnos.ingest.read_oldest_channel_record",
        lambda _channel: {
            "channel": CHANNEL,
            "status": "known",
            "oldest_record_id": 1,
            "oldest_timestamp": NOW.isoformat(),
        },
    )

    with SQLiteStore() as store:
        first = ingest_sysmon(store, max_events=25)
        store.record_collection_run(
            source="sysmon",
            collected_at=NOW,
            started_at=NOW,
            completed_at=NOW,
            oldest_available=None,
            newest_available=None,
            config_hash=None,
            inserted=first.inserted,
            duplicates=first.duplicates,
            source_metadata=first.source_metadata,
        )

        second = ingest_sysmon(store, max_events=25)
        assert observed == [0, 25]
        assert second.source_metadata["bookmarks"] == {CHANNEL: 50}
        assert second.source_metadata["limit_reached"] is True


def test_channel_retention_reset_rewinds_and_persists_safe_bookmark(monkeypatch) -> None:
    observed: list[int] = []
    retention = {
        "channel": CHANNEL,
        "status": "known",
        "oldest_record_id": 3,
        "oldest_timestamp": NOW.isoformat(),
    }

    def read_events(*, max_events: int, after_record_id: int):
        observed.append(after_record_id)
        return ReadResult(events=[], unsupported=0, malformed=[], metadata={"bookmarks": {}})

    monkeypatch.setattr("ichnos.ingest.read_sysmon_events", read_events)
    monkeypatch.setattr("ichnos.ingest.read_sysmon_config_summary", lambda: None)
    monkeypatch.setattr("ichnos.ingest.read_oldest_channel_record", lambda _channel: retention)

    with SQLiteStore() as store:
        store.record_collection_run(
            source="sysmon",
            collected_at=NOW,
            started_at=NOW,
            completed_at=NOW,
            oldest_available=None,
            newest_available=None,
            config_hash=None,
            inserted=0,
            duplicates=0,
            source_metadata={
                "bookmarks": {CHANNEL: 450},
                "retention": {**retention, "oldest_record_id": 400},
            },
        )
        first = ingest_sysmon(store)
        assert first.source_metadata["bookmarks"] == {CHANNEL: 2}
        store.record_collection_run(
            source="sysmon",
            collected_at=NOW,
            started_at=NOW,
            completed_at=NOW,
            oldest_available=None,
            newest_available=None,
            config_hash=None,
            inserted=0,
            duplicates=0,
            source_metadata=first.source_metadata,
        )
        second = ingest_sysmon(store)

    assert observed == [2, 2]
    assert second.source_metadata["bookmarks"] == {CHANNEL: 2}
