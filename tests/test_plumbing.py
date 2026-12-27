from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ichnos.cli import main
from ichnos.collectors.registry import COLLECTORS, CollectorSpec, available_sources
from ichnos.config import Settings, _default_data_dir, load_settings
from ichnos.ingest import IngestReport, ingest_all
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore


def test_settings_defaults_and_path_resolution(tmp_path: Path) -> None:
    settings = load_settings(tmp_path / "missing.toml")

    assert settings.data_dir == tmp_path.resolve()
    assert settings.db_path == (tmp_path / "ichnos.db").resolve()
    assert settings.max_events == 5000
    assert settings.enabled_sources == ("sysmon", "defender", "winlog", "powershell", "windows_security", "windows_system", "download_tags", "services", "scheduled_tasks")
    assert settings.warnings == ()


def test_settings_default_platform_data_directories(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("ichnos.config.Path.home", lambda: tmp_path)
    monkeypatch.setattr("ichnos.config.sys.platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "LocalAppData"))
    assert _default_data_dir() == (tmp_path / "LocalAppData" / "Ichnos")

    monkeypatch.setattr("ichnos.config.sys.platform", "linux")
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert _default_data_dir() == tmp_path / ".ichnos"


def test_settings_toml_overrides_and_ignores_unknown_keys(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        'data_dir = "state"\n'
        'db_path = "events.sqlite"\n'
        'max_events = 23\n'
        'downloads_root = "my-downloads"\n'
        'enabled_sources = ["winlog", "sysmon"]\n'
        'future_option = "ignored"\n',
        encoding="utf-8",
    )

    settings = load_settings(config)
    assert settings.data_dir == (tmp_path / "state").resolve()
    assert settings.db_path == (tmp_path / "state" / "events.sqlite").resolve()
    assert settings.max_events == 23
    assert settings.downloads_root == tmp_path / "my-downloads"
    assert settings.enabled_sources == ("winlog", "sysmon")
    assert settings.warnings == ()


def test_bad_setting_types_fall_back_and_record_warnings(tmp_path: Path) -> None:
    config = tmp_path / "bad.toml"
    config.write_text(
        'max_events = "many"\n'
        'enabled_sources = ["sysmon", 3]\n'
        'db_path = false\n',
        encoding="utf-8",
    )

    settings = load_settings(config)
    assert settings.max_events == 5000
    assert settings.enabled_sources == ("sysmon", "defender", "winlog", "powershell", "windows_security", "windows_system", "download_tags", "services", "scheduled_tasks")
    assert settings.db_path == (tmp_path / "ichnos.db").resolve()
    assert any("max_events" in warning for warning in settings.warnings)
    assert any("enabled_sources" in warning for warning in settings.warnings)
    assert any("db_path" in warning for warning in settings.warnings)


def test_registry_has_one_entry_per_enabled_source() -> None:
    assert set(available_sources()) == {"sysmon", "defender", "winlog", "powershell", "windows_security", "windows_system", "download_tags", "services", "scheduled_tasks"}
    assert set(COLLECTORS) == set(available_sources()) | {"filtering_platform"}
    assert COLLECTORS["filtering_platform"].opt_in is True
    assert all(isinstance(spec, CollectorSpec) for spec in COLLECTORS.values())
    assert all(callable(spec.ingest) for spec in COLLECTORS.values())


def test_ingest_all_keeps_going_after_source_failure(tmp_path: Path, monkeypatch) -> None:
    import ichnos.collectors.registry as registry

    good_report = IngestReport(1, 0, 0, 0, [])
    monkeypatch.setitem(
        registry.COLLECTORS,
        "sysmon",
        CollectorSpec("sysmon", "test", False, "test", lambda store, settings: (_ for _ in ()).throw(RuntimeError("broken source"))),
    )
    monkeypatch.setitem(
        registry.COLLECTORS,
        "defender",
        CollectorSpec("defender", "test", False, "test", lambda store, settings: good_report),
    )
    settings = Settings(data_dir=tmp_path, downloads_root=None, enabled_sources=("sysmon", "defender"))
    with SQLiteStore() as store:
        results = ingest_all(store, settings)
        sysmon_run = store.collection_runs("sysmon")[0]
        defender_run = store.collection_runs("defender")[0]

    assert results == {"sysmon": "broken source", "defender": good_report}
    assert sysmon_run["status"] == "failed"
    assert defender_run["status"] == "success"
    assert isinstance(sysmon_run["started_at"], datetime)
    assert isinstance(sysmon_run["completed_at"], datetime)


def test_cli_status_summarizes_database(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "events.db"
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        'enabled_sources = ["sysmon", "defender", "winlog", "download_tags"]\n',
        encoding="utf-8",
    )
    first = Event(
        event_id="one",
        timestamp=datetime(2026, 10, 1, tzinfo=timezone.utc),
        host="host",
        source="sysmon",
        source_event_id=1,
        category="process_create",
    )
    second = Event(
        event_id="two",
        timestamp=datetime(2026, 10, 2, tzinfo=timezone.utc),
        host="host",
        source="defender",
        source_event_id=1116,
        category="defender_detection",
    )
    with SQLiteStore(str(db_path)) as store:
        store.add_many([first, second])

    assert main(["status", "--db", str(db_path), "--config", str(config_path)]) == 0
    output = capsys.readouterr().out
    assert f"Database: {db_path}" in output
    assert "process_create: 1" in output
    assert "defender_detection: 1" in output
    assert "Oldest event: 2026-10-01T00:00:00.000000Z" in output
    assert "Newest event: 2026-10-02T00:00:00.000000Z" in output
    assert "Enabled sources: sysmon, defender, winlog, download_tags" in output
    assert "Coverage window:" in output
    for source in ("sysmon", "defender", "windows_eventlog", "zone_identifier"):
        assert f"Coverage {source}:" in output


def test_cli_collect_prints_source_errors_and_continues(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setattr(
        "ichnos.cli.ingest_all",
        lambda store, settings: {
            "sysmon": "access denied",
            "defender": IngestReport(2, 1, 0, 0, []),
        },
    )
    db_path = tmp_path / "collect.db"
    config_path = tmp_path / "config.toml"
    config_path.write_text('enabled_sources = ["sysmon", "defender"]\n', encoding="utf-8")
    assert main(["collect", "--db", str(db_path), "--config", str(config_path)]) == 0
    output = capsys.readouterr().out
    assert "sysmon: error: access denied" in output
    assert "defender: inserted=2 duplicates=1 unsupported=0 malformed=0" in output


def test_cli_collect_fails_when_every_source_fails(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "ichnos.cli.ingest_all",
        lambda *_args: {"sysmon": "access denied", "defender": "service unavailable"},
    )
    config_path = tmp_path / "config.toml"
    config_path.write_text('enabled_sources = ["sysmon", "defender"]\n', encoding="utf-8")

    assert main(["collect", "--db", str(tmp_path / "collect.db"), "--config", str(config_path)]) == 1
    assert "sysmon: error" in capsys.readouterr().out


def test_cli_collect_stops_before_writing_when_integrity_preflight_fails(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    db_path = tmp_path / "tampered.db"
    with SQLiteStore(str(db_path)) as store:
        event = Event(
            event_id="tampered-before-collect",
            timestamp=datetime(2026, 12, 27, tzinfo=timezone.utc),
            host="host",
            source="sysmon",
            source_event_id=1,
            category="process_create",
        )
        store.add(event)
        store._conn.execute(
            "UPDATE events SET category = 'modified' WHERE event_id = ?",
            (event.event_id,),
        )
        store._conn.commit()
    called = False

    def should_not_collect(*_args):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr("ichnos.cli.ingest_all", should_not_collect)
    assert main(["collect", "--db", str(db_path)]) == 1
    assert not called
    assert "evidence integrity failure" in capsys.readouterr().err


def test_quiet_ingest_records_collection_observation_interval(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setitem(
        COLLECTORS,
        "services",
        CollectorSpec(
            name="services",
            description="quiet fixture",
            requires_admin=False,
            privacy_note="fixture",
            ingest=lambda *_args: IngestReport(0, 0, 0, 0, []),
        ),
    )
    settings = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "quiet.db",
        downloads_root=None,
        enabled_sources=("services",),
    )

    with SQLiteStore(str(settings.db_path)) as store:
        results = ingest_all(store, settings)
        run = store.collection_runs("windows_services", limit=1)[0]

    assert isinstance(results["services"], IngestReport)
    assert run["recording_start"] == run["started_at"]
    assert run["recording_end"] == run["completed_at"]
    assert run["recording_start"] <= run["recording_end"]


def test_ingest_keeps_event_bounds_separate_from_observation_interval(tmp_path: Path, monkeypatch) -> None:
    event_time = datetime(2020, 1, 1, tzinfo=timezone.utc)
    event = Event(
        event_id="old-service",
        timestamp=event_time,
        host="host",
        source="windows_services",
        source_event_id=1,
        category="service_change",
    )
    monkeypatch.setitem(
        COLLECTORS,
        "services",
        CollectorSpec(
            name="services",
            description="event-bound fixture",
            requires_admin=False,
            privacy_note="fixture",
            ingest=lambda store, *_args: _add_event_and_report(store, event, event_time),
        ),
    )
    settings = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "bounded.db",
        downloads_root=None,
        enabled_sources=("services",),
    )

    with SQLiteStore(str(settings.db_path)) as store:
        ingest_all(store, settings)
        run = store.collection_runs("windows_services", limit=1)[0]

    assert run["oldest_available"] == event_time
    assert run["newest_available"] == event_time
    assert run["recording_start"] == run["started_at"]
    assert run["recording_end"] == run["completed_at"]
    assert run["recording_start"] != event_time


def _add_event_and_report(store: SQLiteStore, event: Event, event_time: datetime) -> IngestReport:
    store.add_new([event])
    return IngestReport(
        1,
        0,
        0,
        0,
        [],
        oldest_available=event_time,
        newest_available=event_time,
    )
