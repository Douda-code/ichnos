from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from ichnos.cli import main
from ichnos.collectors.sysmon import read_sysmon_config_identity, read_sysmon_config_summary
from ichnos.config import Settings
from ichnos.coverage import coverage_for_window
from ichnos.findings.engine import run_investigation
from ichnos.findings.models import Anchor
from ichnos.findings.render import render_investigation
from ichnos.ingest import IngestReport, ingest_all
from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.tools.runner import call_tool
from tests.test_findings import assert_no_forbidden_words

BASE = datetime(2026, 12, 9, 2, 0, tzinfo=timezone.utc)


def _ev(event_id: str, offset: int = 0, *, source: str = "sysmon", category: str = "process_create") -> Event:
    return Event(
        event_id=event_id,
        timestamp=BASE + timedelta(seconds=offset),
        host="LAB-HOST",
        source=source,
        source_event_id=1,
        category=category,
        image=r"C:\Tools\tool.exe",
        command_line=r"C:\Tools\tool.exe --flag",
        raw=f"<Event>{event_id}</Event>",
    )


def _bracket_events() -> list[Event]:
    events: list[Event] = []
    for source in ("sysmon", "defender", "windows_eventlog", "zone_identifier"):
        events.append(_ev(f"{source}-old", -3600, source=source, category="baseline"))
        events.append(_ev(f"{source}-new", 3600, source=source, category="baseline"))
    return events


def test_event_and_audit_hash_chains_verify_cleanly_including_add_new_duplicates(tmp_path) -> None:
    db = tmp_path / "clean.db"
    with SQLiteStore(str(db)) as store:
        store.add(_ev("e1", 0))
        store.add_many([_ev("e2", 1), _ev("e3", 2)])
        inserted, dups = store.add_new([_ev("e2", 1), _ev("e4", 3)])
        assert (inserted, dups) == (1, 1)

        settings = Settings(data_dir=tmp_path, downloads_root=None, granted_level=0)
        call_tool(store, settings, "events_in_window", {"start": BASE - timedelta(minutes=1), "end": BASE + timedelta(minutes=1)})
        call_tool(store, settings, "live_processes", {})

        integrity = store.verify_integrity()
        assert integrity.ok is True
        assert integrity.events.checked == 4
        assert integrity.audit.checked == 2
        assert integrity.events.head_hash is not None
        assert integrity.audit.head_hash is not None


def test_tamper_scenario_detects_modified_deleted_and_injected_events_and_audit(tmp_path, capsys) -> None:
    db = tmp_path / "tamper.db"
    with SQLiteStore(str(db)) as store:
        store.add_many(_bracket_events())
        store.add(
            Event(
                event_id="det-1",
                timestamp=BASE,
                host="LAB-HOST",
                source="defender",
                source_event_id=1116,
                category="defender_detection",
                details={"detection_id": "d1", "threat_name": "Tool:Win32/EICAR_Test_File"},
            )
        )
        store.add(_ev("e-after", 5))
        call_tool(store, Settings(data_dir=tmp_path, downloads_root=None, granted_level=0), "live_processes", {})
        assert store.verify_integrity().ok is True

    # Tamper 1: modify an event payload directly in SQLite.
    with sqlite3.connect(str(db)) as conn:
        conn.execute("UPDATE events SET command_line = 'notepad.exe' WHERE event_id = 'e-after'")
        conn.commit()

    with SQLiteStore(str(db)) as store:
        report = store.verify_integrity()
        assert report.ok is False
        assert report.events.ok is False
        assert report.events.broken_id == "e-after"
        assert "payload hash mismatch" in (report.events.reason or "")

        result = run_investigation(
            Query(store),
            Anchor("window", None, BASE - timedelta(minutes=1), BASE + timedelta(minutes=1)),
        )
        assert result.integrity_ok is False
        assert result.outcome == "insufficient_evidence"
        assert result.integrity_note is not None
        assert "Evidence integrity unknown" in result.integrity_note
        rendered = render_investigation(result)
        assert "Evidence integrity unknown" in rendered
        assert_no_forbidden_words(rendered)

    assert main(["status", "--db", str(db)]) == 0
    status_out = capsys.readouterr().out
    assert "EVIDENCE INTEGRITY UNKNOWN" in status_out


def test_tamper_scenario_detects_deleted_event_injected_row_and_audit_tamper(tmp_path) -> None:
    db_del = tmp_path / "delete.db"
    with SQLiteStore(str(db_del)) as store:
        store.add_many([_ev("e1", 0), _ev("e2", 1), _ev("e3", 2)])
    with sqlite3.connect(str(db_del)) as conn:
        conn.execute("DELETE FROM events WHERE event_id = 'e2'")
        conn.commit()
    with SQLiteStore(str(db_del)) as store:
        ev_check = store.verify_event_chain()
        assert ev_check.ok is False
        assert "sequence gap" in (ev_check.reason or "")

    db_inj = tmp_path / "inject.db"
    with SQLiteStore(str(db_inj)) as store:
        store.add(_ev("e1", 0))
    with sqlite3.connect(str(db_inj)) as conn:
        conn.execute(
            """INSERT INTO events (event_id, timestamp, host, source, category, source_event_id, details, raw)
               VALUES ('forged', '2026-12-09T02:00:05.000000Z', 'H', 'sysmon', 'process_create', 1, '{}', '')"""
        )
        conn.commit()
    with SQLiteStore(str(db_inj)) as store:
        inj_check = store.verify_event_chain()
        assert inj_check.ok is False
        assert inj_check.broken_id == "forged"
        assert "missing hash-chain metadata" in (inj_check.reason or "")

    db_audit = tmp_path / "audit.db"
    with SQLiteStore(str(db_audit)) as store:
        call_tool(store, Settings(data_dir=tmp_path, downloads_root=None, granted_level=0), "live_processes", {})
    with sqlite3.connect(str(db_audit)) as conn:
        conn.execute("UPDATE audit_log SET ok = 1 WHERE id = 1")
        conn.commit()
    with SQLiteStore(str(db_audit)) as store:
        audit_check = store.verify_audit_chain()
        assert audit_check.ok is False
        assert "payload hash mismatch" in (audit_check.reason or "")
        assert store.verify_integrity().ok is False


def test_overlapping_database_writers_preserve_one_valid_event_chain(tmp_path) -> None:
    db = tmp_path / "overlapping-writers.db"
    with SQLiteStore(str(db)):
        pass
    start = threading.Barrier(2)

    def write_batch(prefix: str) -> None:
        with SQLiteStore(str(db)) as store:
            batch = [_ev(f"{prefix}-{index}", index) for index in range(40)]
            start.wait(timeout=5)
            store.add_many(batch)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(write_batch, prefix) for prefix in ("left", "right")]
        for future in futures:
            future.result(timeout=15)

    with SQLiteStore(str(db)) as store:
        report = store.verify_integrity()
        assert report.ok
        assert report.events.checked == 80
        sequences = [
            row[0]
            for row in store._conn.execute(
                "SELECT chain_seq FROM events ORDER BY chain_seq"
            ).fetchall()
        ]
        assert sequences == list(range(1, 81))


def test_legacy_db_without_chain_columns_migrates_and_marks_unverified(tmp_path) -> None:
    db = tmp_path / "legacy.db"
    with sqlite3.connect(str(db)) as conn:
        conn.executescript(
            """
            CREATE TABLE events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                host TEXT NOT NULL,
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                source_event_id INTEGER NOT NULL,
                process_guid TEXT,
                image TEXT,
                command_line TEXT,
                user TEXT,
                parent_guid TEXT,
                parent_image TEXT,
                file_hash TEXT,
                pid INTEGER,
                details TEXT NOT NULL,
                raw TEXT NOT NULL
            );
            INSERT INTO events VALUES (
                'old-1', '2026-12-09T02:00:00.000000Z', 'H', 'sysmon', 'process_create',
                1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, '{}', ''
            );
            """
        )
    with SQLiteStore(str(db)) as store:
        check = store.verify_event_chain()
        assert check.ok is False
        assert check.broken_id == "old-1"


def test_sysmon_config_identity_runs_and_drift_do_not_use_event_bounds_for_coverage(tmp_path, monkeypatch, capsys) -> None:
    explicit_hash = "A" * 64
    found = read_sysmon_config_identity(
        runner=lambda *_a, **_kw: SimpleNamespace(
            returncode=0,
            stdout=f"Configuration file: C:\\sysmon.xml\nSHA256={explicit_hash.lower()}\n",
            stderr="",
        )
    )
    assert found == explicit_hash

    hashed_text = read_sysmon_config_identity(
        runner=lambda *_a, **_kw: SimpleNamespace(
            returncode=0,
            stdout="Rule configuration (version 4.90):\nProcessCreate onmatch=exclude\n",
            stderr="",
        )
    )
    assert hashed_text is not None and len(hashed_text) == 64

    def missing(*_a, **_kw):
        raise FileNotFoundError("sysmon64")

    assert read_sysmon_config_identity(runner=missing) is None

    import ichnos.collectors.registry as registry

    hashes = iter(["1" * 64, "2" * 64])
    monkeypatch.setitem(
        registry.COLLECTORS,
        "sysmon",
        registry.CollectorSpec(
            "sysmon",
            "test",
            False,
            "test",
            lambda store, settings: IngestReport(
                inserted=0,
                duplicates=0,
                unsupported=0,
                malformed_count=0,
                malformed_samples=[],
                config_hash=next(hashes),
                oldest_available=BASE - timedelta(hours=1),
                newest_available=BASE + timedelta(hours=1),
            ),
        ),
    )

    db = tmp_path / "runs.db"
    settings = Settings(data_dir=tmp_path, db_path=db, downloads_root=None, enabled_sources=("sysmon",))
    with SQLiteStore(str(db)) as store:
        store.add_many(_bracket_events())
        ingest_all(store, settings)
        ingest_all(store, settings)
        runs = store.collection_runs("sysmon")
        assert len(runs) == 2
        assert store.latest_config_hash("sysmon") == "2" * 64

        cov = coverage_for_window(Query(store), BASE - timedelta(minutes=1), BASE + timedelta(minutes=1))
        sysmon_cov = next(item for item in cov.sources if item.source == "sysmon")
        assert sysmon_cov.config_hash == "2" * 64
        assert sysmon_cov.status == "unknown"
        assert sysmon_cov.recording_intervals
        assert not any(
            left < BASE + timedelta(minutes=1) and right >= BASE - timedelta(minutes=1)
            for left, right in sysmon_cov.recording_intervals
        )
        assert any("configuration hash changed" in reason for reason in sysmon_cov.reasons)

    config_file = tmp_path / "config.toml"
    config_file.write_text('enabled_sources = ["sysmon"]\n', encoding="utf-8")
    assert main(["status", "--db", str(db), "--config", str(config_file)]) == 0
    out = capsys.readouterr().out
    assert f"config_hash={'2' * 64}" in out
    assert "Integrity: verified" in out


def test_sysmon_rule_summary_separates_identity_mapping_and_observation() -> None:
    config_hash = "B" * 64
    summary = read_sysmon_config_summary(
        runner=lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=(
                f"SHA256={config_hash}\n"
                "- ProcessCreate onmatch: include\n"
                "- RegistryEvent onmatch: exclude\n"
                "- FutureGroup onmatch: include\n"
            ),
            stderr="",
        )
    )
    assert summary is not None
    assert summary["config_hash"] == config_hash
    assert summary["config_identity_kind"] == "reported_config_sha256"
    rule_coverage = summary["rule_coverage"]
    assert isinstance(rule_coverage, dict)
    assert rule_coverage["known_event_ids"] == [1, 12, 13, 14]
    assert rule_coverage["unknown_rule_groups"] == ["FutureGroup"]
    assert rule_coverage["groups"]["RegistryEvent"]["onmatch"] == "exclude"

    hash_only = read_sysmon_config_summary(
        runner=lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=f"SHA256={config_hash}\n",
            stderr="",
        )
    )
    assert hash_only is not None
    assert hash_only["rule_coverage"]["known_event_ids"] == []


def test_collection_run_tamper_and_tampered_report_fail_closed(tmp_path, capsys) -> None:
    db = tmp_path / "collection-tamper.db"
    settings = Settings(data_dir=tmp_path, db_path=db, downloads_root=None, enabled_sources=("sysmon",))
    with SQLiteStore(str(db)) as store:
        store.record_collection_run(
            source="sysmon",
            collected_at=BASE,
            started_at=BASE,
            completed_at=BASE + timedelta(seconds=1),
            oldest_available=BASE - timedelta(minutes=1),
            newest_available=BASE,
            recording_start=BASE - timedelta(minutes=1),
            recording_end=BASE,
            config_hash="1" * 64,
            inserted=1,
            duplicates=0,
            status="success",
        )
        assert store.verify_integrity().ok is True

    with sqlite3.connect(str(db)) as conn:
        conn.execute("UPDATE collection_runs SET config_hash = 'f' * 64 WHERE id = 1")
        conn.commit()

    with SQLiteStore(str(db)) as store:
        check = store.verify_collection_run_chain()
        assert check.ok is False
        assert "collection-run payload hash mismatch" in (check.reason or "")
        assert store.verify_integrity().ok is False

    assert main(["report", "--db", str(db)]) == 1
    report_out = capsys.readouterr()
    assert "evidence integrity failure" in report_out.err
    assert "Detection report:" not in report_out.out


def test_trusted_external_checkpoint_detects_tamper_and_tail_truncation(tmp_path) -> None:
    db = tmp_path / "checkpoint.db"
    key_file = tmp_path / "checkpoint.key"
    checkpoint = tmp_path / "checkpoint.json"
    key_file.write_bytes(b"external-trusted-key")

    with SQLiteStore(str(db)) as store:
        store.add_many([_ev("e1", 0), _ev("e2", 1)])
        store.record_collection_run(
            source="sysmon",
            collected_at=BASE,
            started_at=BASE,
            completed_at=BASE + timedelta(seconds=1),
            oldest_available=BASE,
            newest_available=BASE,
            recording_start=BASE,
            recording_end=BASE,
            config_hash=None,
            inserted=2,
            duplicates=0,
            status="success",
        )
        document = store.create_trusted_export(checkpoint, key_file.read_bytes())
        assert document["format"] == "ichnos-trusted-export/v1"

        verified, reason = store.verify_trusted_export(checkpoint, key_file.read_bytes())
        assert verified is True
        assert "verified" in reason

    with SQLiteStore(str(db)) as store:
        store.add(_ev("e3", 3))
        verified, reason = store.verify_trusted_export(checkpoint, key_file.read_bytes())
        assert verified is True
        assert "prefix verified" in reason

    checkpoint_text = checkpoint.read_text(encoding="utf-8")
    checkpoint.write_text(checkpoint_text.replace('"event_count": 2', '"event_count": 999'), encoding="utf-8")
    with SQLiteStore(str(db)) as store:
        verified, reason = store.verify_trusted_export(checkpoint, key_file.read_bytes())
        assert verified is False
        assert "HMAC mismatch" in reason

    checkpoint.write_text(checkpoint_text, encoding="utf-8")
    with sqlite3.connect(str(db)) as conn:
        conn.execute("DELETE FROM events WHERE event_id = 'e2'")
        conn.commit()
    with SQLiteStore(str(db)) as store:
        verified, reason = store.verify_trusted_export(checkpoint, key_file.read_bytes())
        assert verified is False
        assert "live database integrity failure" in reason or "event" in reason


def test_external_checkpoint_rejects_different_prefix_and_tail_truncation(tmp_path) -> None:
    key = b"external-checkpoint-key"
    checkpoint = tmp_path / "prefix.json"
    source_db = tmp_path / "source.db"
    with SQLiteStore(str(source_db)) as source:
        source.add(_ev("source-event", 1))
        source.create_trusted_export(checkpoint, key)

    different_db = tmp_path / "different.db"
    with SQLiteStore(str(different_db)) as different:
        different.add(_ev("different-event", 1))
        verified, reason = different.verify_trusted_export(checkpoint, key)
        assert not verified
        assert "prefix mismatch" in reason

    truncated_db = tmp_path / "truncated.db"
    with SQLiteStore(str(truncated_db)) as truncated:
        truncated.add_many([_ev("first", 1), _ev("tail", 2)])
        truncated.create_trusted_export(checkpoint, key)
    with sqlite3.connect(truncated_db) as connection:
        connection.execute("DELETE FROM events WHERE event_id = 'tail'")
    with SQLiteStore(str(truncated_db)) as truncated:
        verified, reason = truncated.verify_trusted_export(checkpoint, key)
        assert not verified
        assert "ahead of the live event chain" in reason
