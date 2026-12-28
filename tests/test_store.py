from __future__ import annotations

import sqlite3
import multiprocessing
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest

from ichnos.schema.event import Event
from ichnos.store import SQLiteStore


def _acquire_collection_lock_in_process(
    db_path: str,
    started: multiprocessing.synchronize.Event,
    acquired: multiprocessing.synchronize.Event,
) -> None:
    with SQLiteStore(db_path) as store:
        started.set()
        with store.collection_lock():
            acquired.set()


def _ts(
    year: int, month: int, day: int, hour: int = 0, minute: int = 0, micro: int = 0
) -> datetime:
    return datetime(year, month, day, hour, minute, 0, micro, tzinfo=timezone.utc)


def _minimal(event_id: str, ts: datetime, **kwargs: object) -> Event:
    base = dict(
        event_id=event_id,
        timestamp=ts,
        host="host1",
        source="sysmon",
        source_event_id=1,
        category="process_create",
    )
    base.update(kwargs)
    return Event(**base)  # type: ignore[arg-type]


def test_round_trip_all_fields() -> None:
    ts = _ts(2026, 10, 19, 12, 16, 934974)
    event = Event(
        event_id="full",
        timestamp=ts,
        host="PC1",
        source="sysmon",
        source_event_id=99,
        category="network",
        process_guid="{guid}",
        pid=4242,
        image="C:\\Windows\\System32\\cmd.exe",
        command_line="cmd.exe /c whoami",
        user="CORP\\alice",
        parent_guid="{parent}",
        parent_image="explorer.exe",
        file_hash="deadbeef",
        details={"dest_ip": "10.0.0.1", "port": 443},
        raw="<Event><Data/></Event>",
    )
    with SQLiteStore() as store:
        store.add(event)
        assert store.get("full") == event


def test_collection_run_schema_migration_preserves_legacy_records(tmp_path) -> None:
    db_path = tmp_path / "legacy-runs.db"
    collected_at = "2026-10-19T12:00:00.000000Z"
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            """CREATE TABLE collection_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                collected_at TEXT NOT NULL,
                source TEXT NOT NULL,
                oldest_available TEXT,
                newest_available TEXT,
                config_hash TEXT,
                inserted INTEGER NOT NULL,
                duplicates INTEGER NOT NULL,
                errors_json TEXT NOT NULL
            )"""
        )
        connection.execute(
            """INSERT INTO collection_runs
               (collected_at, source, oldest_available, newest_available, config_hash,
                inserted, duplicates, errors_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (collected_at, "sysmon", collected_at, collected_at, None, 0, 0, "[]"),
        )

    with SQLiteStore(str(db_path)) as store:
        run = store.collection_runs("sysmon")[0]

    assert run["status"] == "success"
    assert run["started_at"] == run["completed_at"]
    assert run["recording_start"] is None
    assert run["recording_end"] is None


def test_collection_run_round_trip_keeps_observation_and_evidence_bounds_separate() -> None:
    started = _ts(2026, 10, 19, 12, 0)
    completed = _ts(2026, 10, 19, 12, 5)
    oldest = _ts(2026, 10, 1)
    newest = _ts(2026, 10, 18)
    with SQLiteStore() as store:
        store.record_collection_run(
            source="sysmon",
            collected_at=started,
            started_at=started,
            completed_at=completed,
            oldest_available=oldest,
            newest_available=newest,
            recording_start=started,
            recording_end=completed,
            config_hash=None,
            inserted=2,
            duplicates=0,
        )
        run = store.collection_runs("sysmon")[0]

    assert run["recording_start"] == started
    assert run["recording_end"] == completed
    assert run["oldest_available"] == oldest
    assert run["newest_available"] == newest


def test_optional_fields_and_details_round_trip() -> None:
    ts = _ts(2026, 1, 1, micro=1)
    event = _minimal(
        "sparse",
        ts,
        details={"nested": {"a": 1}, "tags": ["x", "y"]},
        raw="payload",
    )
    with SQLiteStore() as store:
        store.add(event)
        got = store.get("sparse")
    assert got == event
    assert got is not None
    assert got.process_guid is None
    assert got.pid is None
    assert got.details == {"nested": {"a": 1}, "tags": ["x", "y"]}


def test_events_in_window_order_bounds_and_category() -> None:
    t0 = _ts(2026, 6, 1, 10, 0, 0)
    t1 = _ts(2026, 6, 1, 11, 0, 100)
    t2 = _ts(2026, 6, 1, 12, 0, 200)
    e0 = _minimal("a", t0, category="process_create")
    e1 = _minimal("b", t1, category="network")
    e2 = _minimal("c", t2, category="process_create")
    with SQLiteStore() as store:
        store.add_many([e2, e0, e1])
        all_in = store.events_in_window(t0, t2)
        assert [e.event_id for e in all_in] == ["a", "b"]
        proc_only = store.events_in_window(t0, t2, category="process_create")
        assert [e.event_id for e in proc_only] == ["a"]
        assert store.events_in_window(t1, t2) == [e1]


def test_duplicate_event_id_raises_integrity_error() -> None:
    ts = _ts(2026, 3, 1)
    e1 = _minimal("dup", ts)
    e2 = _minimal("dup", ts, source_event_id=2)
    with SQLiteStore() as store:
        store.add(e1)
        with pytest.raises(sqlite3.IntegrityError):
            store.add(e2)


def test_command_line_sql_injection_payload_unchanged() -> None:
    payload = "'); DROP TABLE events;--"
    ts = _ts(2026, 7, 4)
    evil = _minimal("evil", ts, command_line=payload)
    safe = _minimal("safe", _ts(2026, 7, 4, micro=1))
    with SQLiteStore() as store:
        store.add(evil)
        got = store.get("evil")
        assert got is not None
        assert got.command_line == payload
        store.add(safe)
        assert store.get("safe") == safe


def test_events_in_window_rejects_naive_datetime() -> None:
    start = datetime(2026, 1, 1, 12, 0, 0)
    end = _ts(2026, 1, 2)
    with SQLiteStore() as store:
        with pytest.raises(ValueError):
            store.events_in_window(start, end)


def test_add_many_rolls_back_whole_batch_on_duplicate() -> None:
    ts = _ts(2026, 3, 1)
    first = _minimal("first", ts)
    duplicate = _minimal("first", ts, source_event_id=2)
    second = _minimal("second", _ts(2026, 3, 1, micro=1))
    with SQLiteStore() as store:
        store.add(first)
        with pytest.raises(sqlite3.IntegrityError):
            store.add_many([second, duplicate])
        assert store.get("second") is None
        assert store.category_counts() == [("process_create", 1)]


def test_store_summary_and_latest_detail_timestamp() -> None:
    t1 = _ts(2026, 5, 1, 10, 0)
    t2 = _ts(2026, 5, 2, 10, 0)
    z1 = _minimal(
        "z1",
        t1,
        source="zone_identifier",
        category="download_tag",
        details={"observed_at_utc": "2026-05-01T11:00:00.000000Z"},
    )
    z2 = _minimal(
        "z2",
        t1,
        source="zone_identifier",
        category="download_tag",
        details={"observed_at_utc": "2026-05-03T12:00:00.000000Z"},
    )
    z_bad = _minimal(
        "z-bad",
        t2,
        source="zone_identifier",
        category="download_tag",
        details={"observed_at_utc": "not-a-timestamp"},
    )
    with SQLiteStore() as store:
        assert store.event_time_bounds() == (None, None)
        assert store.category_counts() == []
        store.add_many([z1, z2, z_bad])
        assert store.category_counts() == [("download_tag", 3)]
        assert store.event_time_bounds() == (t1, t2)
        assert store.latest_detail_timestamp("zone_identifier", "observed_at_utc") == datetime(
            2026, 5, 3, 12, 0, tzinfo=timezone.utc
        )
        assert store.latest_detail_timestamp("sysmon", "observed_at_utc") is None
        with pytest.raises(ValueError, match="detail_key"):
            store.latest_detail_timestamp("zone_identifier", "bad.key")


def test_integrity_verification_cache_tracks_local_and_external_writes(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "integrity-cache.db"
    store = SQLiteStore(str(db_path))
    calls = 0
    incremental_starts: list[int] = []
    verify_event_chain = store.verify_event_chain
    verify_event_chain_from = store._verify_event_chain_from

    def counted_verify():
        nonlocal calls
        calls += 1
        return verify_event_chain()

    def counted_incremental(checked: int, previous_hash: str):
        incremental_starts.append(checked)
        return verify_event_chain_from(checked, previous_hash)

    monkeypatch.setattr(store, "verify_event_chain", counted_verify)
    monkeypatch.setattr(store, "_verify_event_chain_from", counted_incremental)
    store.verify_integrity()
    store.verify_integrity()
    assert calls == 1

    store.add(_minimal("cache-event", _ts(2026, 8, 1)))
    report = store.verify_integrity()
    assert calls == 1
    assert report.events.checked == 1
    assert incremental_starts == [0, 0]

    store.add(_minimal("cache-event-2", _ts(2026, 8, 1, micro=1)))
    report = store.verify_integrity()
    assert report.events.checked == 2
    assert incremental_starts == [0, 0, 1]

    with sqlite3.connect(db_path) as external:
        external.execute("UPDATE events SET category = 'tampered' WHERE event_id = 'cache-event'")
    report = store.verify_integrity()
    assert calls == 2
    assert not report.ok
    store.close()


def test_collection_lock_serializes_runs_for_the_same_database(tmp_path) -> None:
    db_path = tmp_path / "run-lock.db"
    first = SQLiteStore(str(db_path))
    second = SQLiteStore(str(db_path))
    assert first._conn.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
    start = threading.Barrier(2)
    guard = threading.Lock()
    active = 0
    maximum_active = 0

    def run(store: SQLiteStore) -> None:
        nonlocal active, maximum_active
        start.wait(timeout=5)
        with store.collection_lock():
            with guard:
                active += 1
                maximum_active = max(maximum_active, active)
            time.sleep(0.02)
            with guard:
                active -= 1

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(run, store) for store in (first, second)]
            for future in futures:
                future.result(timeout=5)
    finally:
        first.close()
        second.close()

    assert maximum_active == 1


def test_collection_lock_serializes_separate_processes(tmp_path) -> None:
    db_path = tmp_path / "process-run-lock.db"
    context = multiprocessing.get_context("spawn")
    started = context.Event()
    acquired = context.Event()
    process = context.Process(
        target=_acquire_collection_lock_in_process,
        args=(str(db_path), started, acquired),
    )

    with SQLiteStore(str(db_path)) as store:
        with store.collection_lock():
            process.start()
            assert started.wait(timeout=10)
            assert not acquired.wait(timeout=0.25)

    try:
        assert acquired.wait(timeout=10)
        process.join(timeout=10)
        assert process.exitcode == 0
    finally:
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
