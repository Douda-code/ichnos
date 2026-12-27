from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ichnos.cli import main
from ichnos.config import Settings
from ichnos.ingest import IngestReport
from ichnos.protocol import (
    MAX_PROTOCOL_DAYS,
    PROTOCOLS,
    _compare_snapshots,
    run_regular_protocol,
)
from ichnos.reference_data import load_reference_data
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def _event(
    event_id: str,
    category: str,
    *,
    source: str = "sysmon",
    image: str | None = None,
    parent_image: str | None = None,
    offset: int = -1,
) -> Event:
    return Event(
        event_id=event_id,
        timestamp=NOW + timedelta(seconds=offset),
        host="protocol-test-host",
        source=source,
        source_event_id=1,
        category=category,
        image=image,
        parent_image=parent_image,
        process_guid=event_id if category == "process_create" else None,
        details={},
    )


def _settings(tmp_path: Path, *sources: str) -> Settings:
    return Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "events.db",
        downloads_root=None,
        enabled_sources=tuple(sources),
    )


def _record_coverage(store: SQLiteStore, source: str = "sysmon") -> None:
    start = NOW - timedelta(days=1)
    store.record_collection_run(
        source=source,
        collected_at=NOW,
        started_at=NOW,
        completed_at=NOW,
        recording_start=start,
        recording_end=NOW,
        oldest_available=start,
        newest_available=NOW,
        config_hash="test-config",
        inserted=0,
        duplicates=0,
        source_metadata={
            "retention": {"status": "known", "oldest_timestamp": start.isoformat()},
            "sysmon_config": {
                "rule_coverage": {
                    "groups": {"ProcessCreate": {}},
                    "known_event_ids": [1],
                    "unknown_rule_groups": [],
                }
            } if source == "sysmon" else {},
        },
    )


def test_protocol_metadata_has_ordered_dependencies_and_internal_subprotocols() -> None:
    protocol = PROTOCOLS["regular"]
    assert protocol.default_days == 7
    assert protocol.max_days == MAX_PROTOCOL_DAYS
    assert protocol.result_schema_version == 1
    names = [stage.name for stage in protocol.stages]
    assert names.index("integrity") < names.index("coverage") < names.index("parse_normalize")
    assert protocol.stages[1].depends_on == ("integrity_preflight",)
    assert {item.name for item in protocol.subprotocols} >= {
        "downloaded-file",
        "newly-installed-program",
        "unexpected-terminal-process",
        "persistence-service-task-changes",
        "browser-provenance-check",
    }


def test_clean_baseline_returns_no_findings_and_explicit_unknown_coverage(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "windows_services")
    with SQLiteStore() as store:
        _record_coverage(store, "windows_services")
        result = run_regular_protocol(
            store,
            settings,
            days=1,
            now=NOW,
            state_path=tmp_path / "protocol-state.json",
            database_identity=tmp_path / "events.db",
            collector=lambda *_: {"services": IngestReport(0, 0, 0, 0, [])},
        )

    assert result.findings == ()
    assert result.classification == "insufficient_or_unknown_coverage"
    assert any(item["enabled"] and item["status"] == "covered" for item in result.source_coverage)
    assert any(not item["enabled"] and item["status"] == "unknown" for item in result.source_coverage)
    assert result.integrity_ok
    assert not any(stage.status == "failed" for stage in result.stages)


def test_new_anomaly_is_cited_and_terminal_subprotocol_is_routed(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "sysmon")
    with SQLiteStore() as store:
        store.add(_event("terminal-start", "process_create", image=r"C:\Windows\System32\powershell.exe"))
        _record_coverage(store)
        result = run_regular_protocol(
            store,
            settings,
            days=1,
            now=NOW,
            state_path=tmp_path / "protocol-state.json",
            database_identity=tmp_path / "events.db",
            collector=lambda *_: {},
        )

    assert result.classification == "findings_require_review"
    assert any("terminal-start" in finding.evidence for finding in result.findings)
    assert "terminal-start" in result.evidence_event_ids
    terminal = next(item for item in result.subprotocols if item.name == "unexpected-terminal-process")
    assert terminal.selected
    assert terminal.event_ids == ("terminal-start",)


def test_repeated_finding_is_unchanged_and_state_does_not_store_raw_fields(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "sysmon")
    state = tmp_path / "protocol-state.json"
    with SQLiteStore() as store:
        store.add(_event("repeat-terminal", "process_create", image=r"C:\Windows\System32\cmd.exe"))
        _record_coverage(store)
        kwargs = {
            "days": 1,
            "state_path": state,
            "database_identity": tmp_path / "events.db",
            "collector": lambda *_: {},
        }
        first = run_regular_protocol(store, settings, now=NOW, **kwargs)
        second = run_regular_protocol(store, settings, now=NOW, **kwargs)

    assert first.comparison == "no prior snapshot"
    assert any(change["status"] == "unchanged" for change in second.finding_changes)
    serialized_state = state.read_text(encoding="utf-8")
    assert "repeat-terminal" not in serialized_state
    assert "protocol-test-host" not in serialized_state
    assert "finding_fingerprints" in serialized_state
    assert "source_coverage" in json.loads(serialized_state)


def test_finding_after_clean_run_is_classified_as_new(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "sysmon")
    state = tmp_path / "protocol-state.json"
    with SQLiteStore() as store:
        _record_coverage(store)
        common = {
            "days": 1,
            "now": NOW,
            "state_path": state,
            "database_identity": "db",
            "collector": lambda *_: {},
        }
        run_regular_protocol(store, settings, **common)
        store.add(_event("new-terminal", "process_create", image=r"C:\Windows\System32\pwsh.exe"))
        result = run_regular_protocol(store, settings, **common)

    assert any(
        change["status"] == "new" and change["rule_id"] == "process_activity"
        for change in result.finding_changes
    )


def test_incompatible_snapshot_scopes_are_not_compared() -> None:
    current = {
        "schema_version": 1,
        "machine_identity": "host-a",
        "database_identity": "db-a",
        "window_days": 7,
        "window_start": "2026-12-20T00:00:00+00:00",
        "window_end": "2026-12-27T00:00:00+00:00",
        "coverage_contract": "coverage-a",
        "enabled_sources": ["sysmon"],
        "source_config": {"sysmon": "config-a"},
    }
    previous = {
        **current,
        "finding_fingerprints": {
            "prior-expired": {
                "rule_id": "process_activity",
                "evidence_time_end": "2026-12-19T23:00:00+00:00",
            },
            "prior-missing": {
                "rule_id": "process_activity",
                "evidence_time_end": "2026-12-24T23:00:00+00:00",
            },
        },
    }
    changes, comparison = _compare_snapshots(previous, current, {}, NOW - timedelta(days=7))
    assert comparison == "compatible"
    assert {item["status"] for item in changes} == {"expired", "missing"}

    for key, value in (
        ("machine_identity", "host-b"),
        ("database_identity", "db-b"),
        ("window_days", 30),
        ("coverage_contract", "coverage-b"),
        ("enabled_sources", ["defender"]),
        ("source_config", {"sysmon": "config-b"}),
    ):
        incompatible = {**current, key: value}
        changes, comparison = _compare_snapshots(previous, incompatible, {}, NOW - timedelta(days=7))
        assert not changes
        assert comparison.startswith("insufficient:")
    nonoverlap = {
        **current,
        "window_start": "2026-10-01T00:00:00+00:00",
        "window_end": "2026-10-08T00:00:00+00:00",
    }
    changes, comparison = _compare_snapshots(previous, nonoverlap, {}, datetime(2026, 10, 1, tzinfo=timezone.utc))
    assert not changes
    assert "time windows overlap" in comparison


def test_baseline_annotations_preserve_event_provenance_and_do_not_emit_noise(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "sysmon")
    with SQLiteStore() as store:
        store.add(_event(
            "routine-child",
            "process_create",
            image=r"C:\Windows\System32\cmd.exe",
            parent_image=r"C:\Program Files\VMware\vmtoolsd.exe",
        ))
        _record_coverage(store)
        result = run_regular_protocol(
            store,
            settings,
            days=1,
            now=NOW,
            state_path=tmp_path / "state.json",
            database_identity="db",
            collector=lambda *_: {},
        )

    assert any("routine-child" in item["event_ids"] for item in result.baseline_context)
    assert not any("routine-child" in finding.evidence for finding in result.findings)


def test_collection_stage_failure_returns_a_partial_protocol_result(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "sysmon")

    def fail_collection(*_args):
        raise RuntimeError("fixture collection failure")

    with SQLiteStore() as store:
        result = run_regular_protocol(
            store,
            settings,
            days=1,
            now=NOW,
            state_path=tmp_path / "state.json",
            database_identity="db",
            collector=fail_collection,
        )

    collect = next(stage for stage in result.stages if stage.name == "collect")
    assert collect.status == "failed"
    assert result.partial
    assert result.classification == "insufficient_or_unknown_coverage"
    assert any("fixture collection failure" in error for error in collect.errors)


def test_integrity_failure_blocks_collection_and_evidence_queries(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "sysmon")
    called = False

    def should_not_collect(*_args):
        nonlocal called
        called = True
        return {}

    with SQLiteStore() as store:
        store.add(_event("tampered", "baseline"))
        store._conn.execute("UPDATE events SET category = 'modified' WHERE event_id = 'tampered'")
        result = run_regular_protocol(
            store,
            settings,
            days=1,
            now=NOW,
            state_path=tmp_path / "state.json",
            database_identity="db",
            collector=should_not_collect,
        )

    assert not called
    assert not result.integrity_ok
    assert result.findings == ()
    assert result.classification == "insufficient_or_unknown_coverage"
    assert [stage.name for stage in result.stages] == ["integrity_preflight"]


def test_local_reference_catalog_is_bounded_and_provider_neutral(tmp_path: Path) -> None:
    path = tmp_path / "advisories.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "advisories": [{
            "id": "CVE-2026-12345",
            "summary": "Local triage reference.",
            "affected_products": ["Example Product"],
            "references": ["https://example.invalid/advisory"],
            "source": "local fixture",
        }],
    }), encoding="utf-8")

    catalog = load_reference_data(path)
    triage = catalog.triage("cve-2026-12345")
    assert triage.disposition == "reference_for_review"
    assert "does not establish" in triage.caveat
    assert catalog.by_identifier("CVE-1900-1") is None

    path.write_text('{"schema_version": 2, "advisories": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported"):
        load_reference_data(path)


def test_protocol_cli_lists_help_and_runs_with_explicit_window(tmp_path: Path, capsys) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        f'data_dir = "{tmp_path.as_posix()}"\nenabled_sources = []\n',
        encoding="utf-8",
    )
    assert main(["protocol", "list"]) == 0
    listing = json.loads(capsys.readouterr().out)
    assert listing["protocols"][0]["name"] == "regular"
    assert listing["protocols"][0]["result_schema_version"] == 1
    with pytest.raises(SystemExit) as help_exit:
        main(["protocol", "run", "--help"])
    assert help_exit.value.code == 0
    capsys.readouterr()

    database = tmp_path / "events.db"
    assert main([
        "protocol", "run", "regular", "--days", "1",
        "--db", str(database), "--config", str(config),
    ]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["days"] == 1
    assert output["protocol"] == "regular"
    assert output["schema_version"] == 1
    assert "source_coverage" in output
    assert output["integrity_ok"] is True

    assert main([
        "protocol", "run", "regular", "--days", str(MAX_PROTOCOL_DAYS + 1),
        "--db", str(database), "--config", str(config),
    ]) == 1

