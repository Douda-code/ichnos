"""End-to-end: what a collection run is allowed to claim as covered."""

import subprocess
from datetime import datetime, timedelta, timezone

import pytest

import ichnos.ingest as ingest
from ichnos.ingest import _observed_interval
from ichnos.collectors.sysmon import ReadResult
from ichnos.collectors.wfp import read_wfp_events
from ichnos.config import Settings
from ichnos.coverage import coverage_for_window
from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.store import SQLiteStore

CHANNEL = "Microsoft-Windows-Windows Defender/Operational"


def _retention(oldest: datetime, record_id: int = 1, status: str = "known") -> dict:
    return {
        "channel": CHANNEL,
        "status": status,
        "oldest_record_id": record_id,
        "oldest_timestamp": oldest.isoformat(),
    }


def _collect(tmp_path, monkeypatch, retention, result=None, seen=None):
    def read(**kwargs):
        if seen is not None:
            seen.append(kwargs["after_record_id"])
        return result or ReadResult([], 0, [], {"limit_reached": False})

    monkeypatch.setattr(ingest, "read_oldest_channel_record", lambda *_a, **_k: retention)
    monkeypatch.setattr(ingest, "read_defender_events", read)
    store = SQLiteStore(str(tmp_path / "c.db"))
    end = datetime.now(timezone.utc)
    ingest.ingest_all(store, Settings(data_dir=tmp_path, enabled_sources=("defender",)))
    report = coverage_for_window(Query(store), end - timedelta(hours=1), end)
    return next(item for item in report.sources if item.source == "defender")


def _ago(**delta) -> datetime:
    return datetime.now(timezone.utc) - timedelta(**delta)


def test_quiet_successful_collection_covers_the_last_hour(tmp_path, monkeypatch):
    assert _collect(tmp_path, monkeypatch, _retention(_ago(days=30))).status == "covered"


def test_few_matching_events_do_not_make_complete_read_partial(tmp_path, monkeypatch):
    event = Event(
        event_id="d:1",
        timestamp=_ago(minutes=30),
        host="h",
        source="defender",
        source_event_id=1116,
        category="av_detection",
    )
    result = ReadResult([event], 0, [], {"limit_reached": False})
    assert _collect(tmp_path, monkeypatch, _retention(_ago(days=30)), result).status == "covered"


def test_log_that_wrapped_inside_the_window_is_partial(tmp_path, monkeypatch):
    assert _collect(tmp_path, monkeypatch, _retention(_ago(minutes=10))).status == "partial"


def test_truncated_read_is_not_covered(tmp_path, monkeypatch):
    event = Event(event_id="d:1", timestamp=_ago(minutes=30), host="h", source="defender",
                  source_event_id=1116, category="av_detection")
    result = ReadResult([event], 0, [], {"limit_reached": True})
    assert _collect(tmp_path, monkeypatch, _retention(_ago(days=30)), result).status == "partial"


def test_limited_read_uses_record_cursor_time_not_matching_event_bounds():
    retained = _ago(days=30)
    read_through = _ago(minutes=20)
    interval = _observed_interval(
        {
            "retention": _retention(retained),
            "limit_reached": True,
            "read_through": read_through.isoformat(),
        },
        datetime.now(timezone.utc),
    )
    assert interval == (retained, read_through)


def test_limited_backlog_is_partial_until_bookmark_catches_up(tmp_path, monkeypatch):
    retained = _ago(days=30)
    window_start = _ago(hours=1)
    window_end = datetime.now(timezone.utc)
    limit_end = window_start + timedelta(minutes=30)
    results = [
        ReadResult(
            [],
            0,
            [],
            {
                "limit_reached": True,
                "event_limit": 5000,
                "read_through": limit_end.isoformat(),
                "bookmarks": {CHANNEL: 5000},
            },
        ),
        ReadResult([], 0, [], {"limit_reached": False, "bookmarks": {}}),
    ]
    seen: list[int] = []

    def read(**kwargs):
        seen.append(kwargs["after_record_id"])
        return results.pop(0)

    monkeypatch.setattr(ingest, "read_oldest_channel_record", lambda *_a, **_k: _retention(retained))
    monkeypatch.setattr(ingest, "read_defender_events", read)
    store = SQLiteStore(str(tmp_path / "catchup.db"))
    settings = Settings(data_dir=tmp_path, enabled_sources=("defender",))

    ingest.ingest_all(store, settings)
    first = next(
        item for item in coverage_for_window(Query(store), window_start, window_end).sources
        if item.source == "defender"
    )
    assert first.status == "partial"
    assert any("repeat until the limit is no longer reached" in reason for reason in first.reasons)

    ingest.ingest_all(store, settings)
    caught_up = next(
        item for item in coverage_for_window(Query(store), window_start, window_end).sources
        if item.source == "defender"
    )
    assert caught_up.status == "covered"
    assert seen == [0, 5000]


@pytest.mark.parametrize("status", ["unknown", "empty"])
def test_unprovable_retention_is_not_covered(tmp_path, monkeypatch, status):
    retention = _retention(_ago(days=30), status=status)
    assert _collect(tmp_path, monkeypatch, retention).status != "covered"


def test_recreated_log_restarts_from_its_first_record(tmp_path, monkeypatch):
    seen: list[int] = []
    result = ReadResult([], 0, [], {"limit_reached": False, "bookmarks": {CHANNEL: 900}})
    _collect(tmp_path, monkeypatch, _retention(_ago(days=30)), result, seen)
    _collect(tmp_path, monkeypatch, _retention(_ago(days=30)), result, seen)
    # Same oldest record number, different time: the log was cleared and restarted.
    _collect(tmp_path, monkeypatch, _retention(_ago(minutes=5)), None, seen)
    assert seen[0] == 0
    assert seen[-1] == 0


def test_unreadable_record_is_not_covered(tmp_path, monkeypatch):
    result = ReadResult([], 0, ["bad record"], {"limit_reached": False})
    assert _collect(tmp_path, monkeypatch, _retention(_ago(days=30)), result).status == "partial"


def test_unsupported_record_is_not_covered(tmp_path, monkeypatch):
    result = ReadResult([], 1, [], {"limit_reached": False})
    assert _collect(tmp_path, monkeypatch, _retention(_ago(days=30)), result).status == "partial"


@pytest.mark.parametrize("failure", ["timeout", "denied"])
def test_failed_network_query_is_recorded_as_failed(tmp_path, monkeypatch, failure):
    def run(cmd, **_kwargs):
        if "qe" not in cmd:
            return subprocess.CompletedProcess(cmd, 0, "  Success and Failure", "")
        if failure == "timeout":
            raise subprocess.TimeoutExpired(cmd, 30)
        return subprocess.CompletedProcess(cmd, 5, "", "Access is denied.")

    result = read_wfp_events(opt_in=True, runner=run)
    assert result.errors
