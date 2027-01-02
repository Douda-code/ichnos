from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ichnos.cli import main
from ichnos.config import Settings
from ichnos.ingest import IngestReport
from ichnos.protocol import (
    MAX_PROTOCOL_HOURS,
    PROTOCOLS,
    _compare_snapshots,
    _coverage_summary,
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
    assert protocol.default_hours == 1
    assert protocol.max_hours == MAX_PROTOCOL_HOURS
    assert protocol.result_schema_version == 2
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
            hours=1,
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
            hours=1,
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
            "hours": 1,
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
            "hours": 1,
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
        "schema_version": 2,
        "machine_identity": "host-a",
        "database_identity": "db-a",
        "window_hours": 168,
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
        ("window_hours", 720),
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
            hours=1,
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
            hours=1,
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
            hours=1,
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


def test_regular_protocol_defaults_to_one_hour_and_collects_internally(
    tmp_path: Path, monkeypatch
) -> None:
    from ichnos import protocol

    settings = _settings(tmp_path)
    calls = []

    def collect(store, received_settings):
        calls.append((store, received_settings))
        return {}

    monkeypatch.setattr(protocol, "ingest_all", collect)
    with SQLiteStore() as store:
        result = run_regular_protocol(
            store,
            settings,
            now=NOW,
            state_path=tmp_path / "state.json",
            database_identity="db",
        )

    assert len(calls) == 1
    assert calls[0][1] is settings
    assert result.window_end - result.window_start == timedelta(hours=1)
    assert result.hours == 1
    assert result.stages[1].name == "collect"


def test_partial_collection_failure_preserves_results_and_coverage_caveats(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "sysmon", "windows_services")
    with SQLiteStore() as store:
        result = run_regular_protocol(
            store,
            settings,
            hours=1,
            now=NOW,
            state_path=tmp_path / "state.json",
            database_identity="db",
            collector=lambda *_: {
                "sysmon": "access denied",
                "windows_services": IngestReport(0, 0, 0, 0, []),
            },
        )

    collect = next(stage for stage in result.stages if stage.name == "collect")
    assert collect.status == "partial"
    assert result.partial
    assert result.integrity_ok
    assert result.classification == "insufficient_or_unknown_coverage"
    assert any("sysmon: access denied" in error for error in collect.errors)
    assert any("Latest protocol collection failed: access denied" in " ".join(item["reasons"])
               for item in result.source_coverage)


def test_protocol_cli_lists_help_and_runs_with_internal_collection(tmp_path: Path, capsys, monkeypatch) -> None:
    from ichnos import protocol

    config = tmp_path / "config.toml"
    config.write_text(
        f'data_dir = "{tmp_path.as_posix()}"\nenabled_sources = []\n',
        encoding="utf-8",
    )
    assert main(["protocol", "list"]) == 0
    listing = json.loads(capsys.readouterr().out)
    assert listing["protocols"][0]["name"] == "regular"
    assert listing["protocols"][0]["result_schema_version"] == 2
    assert listing["protocols"][0]["default_hours"] == 1
    with pytest.raises(SystemExit) as help_exit:
        main(["run", "--help"])
    assert help_exit.value.code == 0
    help_text = capsys.readouterr().out
    assert "--hours" in help_text
    assert "--json" in help_text
    assert "Collection is included" in help_text
    assert "up to two main findings" in help_text
    assert "secondary findings and detailed checks" in help_text
    assert "--days" not in help_text
    assert "regular" not in help_text

    database = tmp_path / "events.db"
    collection_calls = []

    def collect(store, settings):
        collection_calls.append(settings)
        return {}

    monkeypatch.setattr(protocol, "ingest_all", collect)
    assert main(["run", "--db", str(database), "--config", str(config)]) == 0
    output = capsys.readouterr().out
    assert output.startswith("Ichnos run summary\n")
    assert "Result: Possible but undercovered" in output
    assert "Classification:" in output
    assert "Integrity: verified" in output
    assert "Window (UTC):" in output
    assert "Main findings:" in output
    assert "Coverage: incomplete" in output
    assert "Caveat:" not in output and "Next:" in output
    with pytest.raises(json.JSONDecodeError):
        json.loads(output)

    assert main(["run", "--json", "--db", str(database), "--config", str(config)]) == 0
    output = json.loads(capsys.readouterr().out)
    assert len(collection_calls) == 2
    assert output["hours"] == 1
    assert datetime.fromisoformat(output["window_end"]) - datetime.fromisoformat(output["window_start"]) == timedelta(hours=1)
    assert output["protocol"] == "regular"
    assert output["schema_version"] == 2
    assert "source_coverage" in output
    assert isinstance(output["findings"], list)
    assert isinstance(output["checks"], list)
    assert isinstance(output["evidence_event_ids"], list)
    assert output["integrity_ok"] is True

    assert main([
        "protocol", "run", "regular", "--hours", "1",
        "--db", str(database), "--config", str(config),
    ]) == 1
    assert main([
        "run", "--hours", str(MAX_PROTOCOL_HOURS + 1),
        "--db", str(database), "--config", str(config),
    ]) == 1


def test_protocol_cli_returns_failure_when_all_configured_sources_fail(
    tmp_path: Path,
    capsys,
    monkeypatch,
) -> None:
    config = tmp_path / "failed-sources.toml"
    config.write_text(
        f'data_dir = "{tmp_path.as_posix()}"\nenabled_sources = ["sysmon"]\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "ichnos.protocol.ingest_all",
        lambda *_args: {"sysmon": "access denied"},
    )

    assert main(["run", "--config", str(config), "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    collect = next(stage for stage in result["stages"] if stage["name"] == "collect")
    assert collect["status"] == "failed"
    assert any(
        "No configured collection source completed successfully" in error
        for error in collect["errors"]
    )


def test_concise_summary_shows_main_eicar_evidence_only() -> None:
    from types import SimpleNamespace

    from ichnos.cli import _render_protocol_summary
    from ichnos.findings.models import Finding

    av = Finding(
        rule_id="av_detection",
        claim="Defender detected Tool:Win32/EICAR_Test_File; recorded action: Quarantined",
        evidence=("detect-1", "action-1"),
        strength="strong",
        benign_alternatives=(),
        required_sources=("defender",),
        coverage_status="partial",
        needed_followup="Verify Defender's recorded quarantine action and the file hash.",
    )
    repeated_av = Finding(**{
        **av.__dict__,
        "evidence": ("detect-2", "action-2"),
    })
    download = Finding(
        rule_id="download_source",
        claim="Weak download-source context for eicar.com (not confirmed provenance): https://secure.eicar.org/eicar.com.",
        evidence=("detect-1", "download-1"),
        strength="weak",
        benign_alternatives=(),
        required_sources=("defender", "zone_identifier"),
        coverage_status="unknown",
        needed_followup="Compare with the browser's own download history.",
    )
    log_clear = Finding(
        rule_id="log_cleared",
        claim="Windows Security recorded an event log clear.",
        evidence=("log-clear-1",),
        strength="strong",
        benign_alternatives=(),
        required_sources=("windows_security",),
        coverage_status="unknown",
        needed_followup="Review the event log clear record and nearby events.",
    )
    persistence = Finding(
        rule_id="persistence_writes",
        claim="A persistence location was modified.",
        evidence=("persistence-1",),
        strength="weak",
        benign_alternatives=(),
        required_sources=("sysmon",),
        coverage_status="unknown",
        needed_followup="Review the modified location.",
    )
    service_noise = Finding(
        rule_id="system_changes",
        claim="Recorded services or scheduled tasks: ExampleService.",
        evidence=("service-1",),
        strength="weak",
        benign_alternatives=(),
        required_sources=("windows_security",),
        coverage_status="unknown",
        needed_followup="Verify the registered executable paths and trigger accounts.",
    )
    result = SimpleNamespace(
        findings=(download, av, repeated_av, log_clear, persistence, service_noise),
        classification="findings_require_review",
        partial=True,
        integrity_ok=True,
        window_start=NOW - timedelta(hours=1),
        window_end=NOW,
        source_coverage=(
            {"source": "defender", "status": "partial", "enabled": True, "reasons": ()},
            {"source": "sysmon", "status": "unknown", "enabled": True, "reasons": ("Latest protocol collection failed: access denied",)},
            {"source": "windows_security", "status": "unknown", "enabled": True, "reasons": ()},
        ),
    )

    rendered = _render_protocol_summary(result)

    assert "Main findings:\n- Defender recorded the EICAR detection and quarantine." in rendered
    assert "(strong evidence; Defender, 4 records)." in rendered
    assert "- Windows Security recorded an event log clear." in rendered
    assert rendered.count("\n- ") == 2
    assert "Coverage: Defender partial; Security unavailable" in rendered
    assert "Supporting context" not in rendered
    assert "Weak download-source" not in rendered
    assert "Recorded services or scheduled tasks" not in rendered
    assert "persistence location" not in rendered
    assert "Confirmed in this window" in rendered
    assert "Next: Verify Defender's recorded quarantine action and the file hash." in rendered
    assert "Coverage warning:" not in rendered
    assert "Findings (ranked)" not in rendered
    assert "1." not in rendered
    assert not rendered.lstrip().startswith("{")


def test_concise_summary_distinguishes_complete_empty_result() -> None:
    from types import SimpleNamespace

    from ichnos.cli import _render_protocol_summary

    result = SimpleNamespace(
        findings=(),
        classification="no_notable_findings",
        partial=False,
        integrity_ok=True,
        window_start=NOW - timedelta(hours=1),
        window_end=NOW,
        source_coverage=({"source": "defender", "status": "covered", "enabled": True, "reasons": ()},),
    )

    rendered = _render_protocol_summary(result)

    assert "Result: No implemented check found anything" in rendered
    assert "Main findings:\n- No primary findings recorded." in rendered
    assert "Coverage: complete" in rendered


def test_undercovered_next_identifies_collection_failure() -> None:
    from types import SimpleNamespace

    from ichnos.cli import _render_protocol_summary

    result = SimpleNamespace(
        findings=(),
        classification="insufficient_or_unknown_coverage",
        partial=True,
        integrity_ok=True,
        window_start=NOW - timedelta(hours=1),
        window_end=NOW,
        source_coverage=(
            {"source": "sysmon", "status": "unknown", "enabled": True, "reasons": ("Latest protocol collection failed: access denied",)},
        ),
    )

    rendered = _render_protocol_summary(result)

    assert "Result: Possible but undercovered" in rendered
    assert "Coverage: incomplete" in rendered
    assert "Sysmon: Latest protocol collection failed" in rendered
    assert "access denied" in rendered
    assert "Confirmed in this window" not in rendered
    assert "Missing evidence:" not in rendered
    assert "Next: Restore relevant source coverage before drawing conclusions." in rendered


def test_run_json_coverage_includes_collection_diagnostics() -> None:
    report = IngestReport(
        0,
        0,
        2,
        1,
        ["malformed"],
        errors=["Access is denied."],
        source_metadata={
            "limit_reached": True,
            "event_limit": 5000,
            "queried_record_count": 5000,
            "retention": {"channel": "Security", "status": "unknown"},
        },
    )
    source = _coverage_summary("windows_security", None, report, enabled=True)

    assert source["diagnostics"] == {
        "limit_reached": True,
        "event_limit": 5000,
        "queried_record_count": 5000,
        "channel_record_counts": None,
        "unsupported_records": 2,
        "malformed_records": 1,
        "errors": ["Access is denied."],
        "retention": {"channel": "Security", "status": "unknown"},
    }

