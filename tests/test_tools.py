from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from ichnos.cli import main
from ichnos.config import Settings, load_settings
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.tools.registry import CONTEXT_HANDLERS, HANDLERS, MAX_ITEMS, TOOLS
from ichnos.tools.runner import call_tool

START = datetime(2026, 11, 9, 12, 0, tzinfo=timezone.utc)


def _event(index: int, *, raw: str = "") -> Event:
    return Event(
        event_id=f"event-{index}",
        timestamp=START + timedelta(seconds=index),
        host="host",
        source="sysmon",
        source_event_id=1,
        category="process_create",
        process_guid="guid-1",
        image=r"C:\Tools\tool.exe",
        command_line=r"C:\Tools\tool.exe --argument",
        user="user-name",
        details={"key": "value"},
        raw=raw,
    )


def _settings(tmp_path, granted_level: int = 0) -> Settings:
    return Settings(data_dir=tmp_path, downloads_root=None, granted_level=granted_level)


def _params() -> dict[str, object]:
    return {"start": START, "end": START + timedelta(minutes=1)}


def _audit(store: SQLiteStore):
    return store.audit_list(100)


def test_specs_are_valid_and_include_all_planned_tools() -> None:
    assert len(TOOLS) == len(set(TOOLS))
    assert {
        "live_processes", "live_connections", "startup_items", "scan_download_tags",
        "hash_file", "signature_check", "yara_scan", "file_metadata", "quarantine_file", "end_process",
    } <= set(TOOLS)
    for key, spec in TOOLS.items():
        assert key == spec.name
        assert spec.description.strip()
        assert spec.privacy_note.strip()
        assert 0 <= spec.level <= 3
        assert spec.target_kind in {"window", "process", "file", "detection", "none"}
        assert spec.cost in {"low", "medium", "high"}
        assert isinstance(spec.read_only, bool)
        assert all(param.type in {"str", "int", "float", "datetime"} for param in spec.params)
    assert all(TOOLS[name].implemented for name in (
        "live_processes", "live_connections", "startup_items",
        "scan_download_tags", "hash_file", "signature_check", "yara_scan", "file_metadata",
    ))
    assert all(not TOOLS[name].implemented for name in (
        "quarantine_file", "end_process",
    ))


def test_level_zero_window_tool_returns_bounded_fields_without_raw(tmp_path) -> None:
    with SQLiteStore() as store:
        store.add(_event(1, raw="<Event>secret</Event>"))
        result = call_tool(store, _settings(tmp_path), "events_in_window", _params())
        assert result.ok
        payload = json.dumps(result.data)
        assert "event-1" in payload
        assert "tool.exe" in payload
        assert "raw" not in payload.casefold()
        assert "<event" not in payload.casefold()
        assert result.truncated is False
        assert _audit(store)[0]["ok"] is True


def test_targeted_analysis_tool_records_collection_run(tmp_path, monkeypatch) -> None:
    monkeypatch.setitem(
        CONTEXT_HANDLERS,
        "hash_file",
        lambda store, settings, params: ({"input_hash": "a" * 64}, False),
    )
    with SQLiteStore() as store:
        result = call_tool(
            store,
            _settings(tmp_path, granted_level=2),
            "hash_file",
            {"path": r"C:\sample.exe"},
        )
        runs = store.collection_runs("targeted_analysis")

    assert result.ok
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["recording_start"] <= runs[0]["recording_end"]


def test_all_implemented_level_zero_wrappers_return_json_safe_data(tmp_path) -> None:
    parent = Event(
        event_id="parent",
        timestamp=START - timedelta(seconds=2),
        host="host",
        source="sysmon",
        source_event_id=1,
        category="process_create",
        process_guid="parent-guid",
        image=r"C:\Tools\parent.exe",
    )
    root = Event(
        event_id="root",
        timestamp=START,
        host="host",
        source="sysmon",
        source_event_id=1,
        category="process_create",
        process_guid="guid-1",
        parent_guid="parent-guid",
        image=r"C:\Tools\tool.exe",
    )
    child = Event(
        event_id="child",
        timestamp=START + timedelta(seconds=1),
        host="host",
        source="sysmon",
        source_event_id=1,
        category="process_create",
        process_guid="child-guid",
        parent_guid="guid-1",
        image=r"C:\Tools\child.exe",
    )
    termination = Event(
        event_id="end",
        timestamp=START + timedelta(seconds=5),
        host="host",
        source="sysmon",
        source_event_id=5,
        category="process_terminate",
        process_guid="guid-1",
        image=r"C:\Tools\tool.exe",
    )
    with SQLiteStore() as store:
        store.add_many([parent, root, child, termination])
        settings = _settings(tmp_path)
        calls = {
            "events_in_window": _params(),
            "events_for_process": {"process_guid": "guid-1"},
            "ancestors": {"process_guid": "guid-1"},
            "process_tree": {"process_guid": "guid-1"},
            "process_end": {"process_guid": "guid-1"},
            "coverage": _params(),
            "investigate_window": _params(),
            "events_for_file": {"path": "tool.exe"},
            "events_for_program": {"program": "tool.exe", **_params()},
            "events_for_destination": {"port": 443, **_params()},
        }
        results = {
            name: call_tool(store, settings, name, params)
            for name, params in calls.items()
        }
        assert all(result.ok for result in results.values())
        assert all(json.dumps(result.data) for result in results.values())
        assert results["process_end"].data["event"]["event_id"] == "end"
        assert "raw" not in json.dumps([result.data for result in results.values()]).casefold()
        assert "<event" not in json.dumps([result.data for result in results.values()]).casefold()
        assert len(_audit(store)) == len(calls)


def test_planned_tool_and_permission_denial_are_audited(tmp_path) -> None:
    with SQLiteStore() as store:
        planned = call_tool(store, _settings(tmp_path, 3), "quarantine_file", {"path": "file.exe"})
        denied = call_tool(store, _settings(tmp_path, 0), "live_processes", {})
        assert not planned.ok and planned.error == "tool is planned but not implemented"
        assert not denied.ok and denied.error == "needs permission level 1"
        entries = _audit(store)
        assert len(entries) == 2
        assert {item["tool"] for item in entries} == {"quarantine_file", "live_processes"}
        assert all(item["ok"] is False for item in entries)


def test_invalid_parameters_are_rejected_and_each_attempt_is_audited(tmp_path) -> None:
    with SQLiteStore() as store:
        bad_calls = [
            {"start": START.isoformat(), "end": START + timedelta(minutes=1)},
            {"start": START, "end": START + timedelta(minutes=1), "limit": 0},
            {**_params(), "unexpected": "value"},
            {"start": START, "end": START + timedelta(days=32)},
        ]
        results = [call_tool(store, _settings(tmp_path), "events_in_window", params) for params in bad_calls]
        assert all(not result.ok for result in results)
        assert "must be datetime" in results[0].error
        assert "below" in results[1].error
        assert "unknown parameter" in results[2].error
        assert "31 days" in results[3].error
        assert len(_audit(store)) == len(bad_calls)


def test_list_cap_sets_truncated_and_audit_records_count(tmp_path) -> None:
    with SQLiteStore() as store:
        store.add_many([_event(index) for index in range(MAX_ITEMS + 1)])
        result = call_tool(
            store,
            _settings(tmp_path),
            "events_in_window",
            {"start": START, "end": START + timedelta(days=1)},
        )
        assert result.ok and result.truncated
        assert len(result.data["items"]) == MAX_ITEMS
        assert _audit(store)[0]["result_count"] == MAX_ITEMS


def test_tool_exception_is_caught_and_only_type_is_audited(tmp_path, monkeypatch) -> None:
    def fail(query, params):
        raise RuntimeError("sensitive internal details")

    monkeypatch.setitem(HANDLERS, "events_in_window", fail)
    with SQLiteStore() as store:
        result = call_tool(store, _settings(tmp_path), "events_in_window", _params())
        entry = _audit(store)[0]
        assert not result.ok
        assert result.error == "RuntimeError"
        assert entry["error"] == "RuntimeError"
        assert "sensitive internal details" not in json.dumps(entry)


def test_audit_api_is_append_and_list_only(tmp_path) -> None:
    with SQLiteStore() as store:
        assert callable(store.audit_append)
        assert callable(store.audit_list)
        assert not any("update" in name.lower() or "delete" in name.lower() for name in dir(store))


def test_audit_parameter_values_are_cleaned_and_capped_at_200_characters(tmp_path) -> None:
    with SQLiteStore() as store:
        call_tool(store, _settings(tmp_path), "unknown_name", {"value": "x" * 500})
        params = json.loads(_audit(store)[0]["params_json"])
        assert len(params["value"]) == 200


def test_granted_level_clamps_and_bad_values_warn(tmp_path) -> None:
    config = tmp_path / "settings.toml"
    config.write_text("granted_level = 8\n", encoding="utf-8")
    high = load_settings(config)
    assert high.granted_level == 3
    assert any("clamped" in warning for warning in high.warnings)

    config.write_text("granted_level = -4\n", encoding="utf-8")
    low = load_settings(config)
    assert low.granted_level == 0
    assert any("clamped" in warning for warning in low.warnings)

    config.write_text('granted_level = "admin"\n', encoding="utf-8")
    invalid = load_settings(config)
    assert invalid.granted_level == 0
    assert any("granted_level" in warning for warning in invalid.warnings)
    assert Settings(data_dir=tmp_path, granted_level=99).granted_level == 3


def test_cli_tools_and_audit_commands(tmp_path, capsys) -> None:
    config = tmp_path / "settings.toml"
    config.write_text('granted_level = 0\n', encoding="utf-8")
    assert main(["tools", "--config", str(config)]) == 0
    tools_output = capsys.readouterr().out
    assert "events_in_window" in tools_output
    assert "live_processes" in tools_output and "needs level 1" in tools_output
    assert "planned" in tools_output

    db = tmp_path / "tools.db"
    with SQLiteStore(str(db)) as store:
        result = call_tool(store, _settings(tmp_path), "events_in_window", _params(), caller="test")
        assert result.ok
    assert main(["audit", "--db", str(db), "--config", str(config), "--limit", "1"]) == 0
    audit_output = capsys.readouterr().out
    assert "caller=test" in audit_output
    assert "tool=events_in_window" in audit_output


def test_level_one_live_tools_enforce_opt_in_and_audit_counts(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(
        "ichnos.tools.registry.snapshot_processes",
        lambda limit=MAX_ITEMS: {
            "snapshot_time_utc": "2026-12-09T01:15:00.000000Z",
            "point_in_time": True,
            "items": [{"pid": 1, "ppid": 0, "name": "init.exe", "exe": None, "unavailable_fields": ["exe"]}],
            "total_observed": 2,
            "exited_during_scan": 0,
            "unavailable_fields": ["exe"],
            "truncated": limit < 2,
            "note": "Point-in-time snapshot only.",
        },
    )
    monkeypatch.setattr(
        "ichnos.tools.registry.snapshot_connections",
        lambda limit=MAX_ITEMS: {
            "snapshot_time_utc": "2026-12-09T01:15:00.000000Z",
            "point_in_time": True,
            "connections": [{"pid": 1, "process_name": "init.exe", "protocol": "tcp", "status": "ESTABLISHED"}],
            "listeners": [
                {"pid": 1, "process_name": "init.exe", "protocol": "tcp", "status": "LISTEN"},
                {"pid": None, "process_name": None, "protocol": "udp", "status": "NONE"},
            ],
            "total_connections": 1,
            "total_listeners": 2,
            "unavailable_fields": ["pid", "process_name"],
            "unavailable_reason": None,
            "truncated": False,
            "note": "Point-in-time snapshot only.",
        },
    )
    monkeypatch.setattr(
        "ichnos.tools.registry.snapshot_startup_items",
        lambda limit=MAX_ITEMS: {
            "snapshot_time_utc": "2026-12-09T01:15:00.000000Z",
            "point_in_time": True,
            "items": [{"scope": "user", "location": "Run", "kind": "registry", "name": "App", "value": "app.exe"}],
            "total_observed": 1,
            "unavailable_sources": [],
            "unavailable_fields": [],
            "truncated": False,
            "note": "Point-in-time snapshot only.",
        },
    )

    with SQLiteStore() as store:
        for tool_name in ("live_processes", "live_connections", "startup_items"):
            denied = call_tool(store, _settings(tmp_path, 0), tool_name, {})
            assert not denied.ok
            assert denied.error == "needs permission level 1"

        proc_res = call_tool(store, _settings(tmp_path, 1), "live_processes", {"limit": 1})
        conn_res = call_tool(store, _settings(tmp_path, 1), "live_connections", {})
        startup_res = call_tool(store, _settings(tmp_path, 1), "startup_items", {})
        bad_limit = call_tool(store, _settings(tmp_path, 1), "live_processes", {"limit": MAX_ITEMS + 1})

        assert proc_res.ok and proc_res.truncated is True
        assert conn_res.ok and conn_res.truncated is False
        assert startup_res.ok and startup_res.truncated is False
        assert not bad_limit.ok and "above" in (bad_limit.error or "")

        entries = _audit(store)
        counts_by_tool = {entry["tool"]: entry["result_count"] for entry in entries if entry["ok"]}
        assert counts_by_tool == {
            "live_processes": 1,
            "live_connections": 3,
            "startup_items": 1,
        }


def test_cli_snapshot_requires_opt_in_and_runs_with_allow_live(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "ichnos.tools.registry.snapshot_processes",
        lambda limit=MAX_ITEMS: {
            "snapshot_time_utc": "2026-12-09T01:15:00.000000Z",
            "point_in_time": True,
            "items": [{"pid": 10, "ppid": 1, "name": "app.exe", "exe": r"C:\app.exe", "unavailable_fields": []}],
            "total_observed": 1,
            "exited_during_scan": 0,
            "unavailable_fields": [],
            "truncated": False,
            "note": "Point-in-time snapshot only.",
        },
    )
    monkeypatch.setattr(
        "ichnos.tools.registry.snapshot_connections",
        lambda limit=MAX_ITEMS: {
            "snapshot_time_utc": "2026-12-09T01:15:00.000000Z",
            "point_in_time": True,
            "connections": [],
            "listeners": [],
            "total_connections": 0,
            "total_listeners": 0,
            "unavailable_fields": ["connections", "listeners"],
            "unavailable_reason": "AccessDenied",
            "truncated": False,
            "note": "Point-in-time snapshot only.",
        },
    )
    monkeypatch.setattr(
        "ichnos.tools.registry.snapshot_startup_items",
        lambda limit=MAX_ITEMS: {
            "snapshot_time_utc": "2026-12-09T01:15:00.000000Z",
            "point_in_time": True,
            "items": [],
            "total_observed": 0,
            "unavailable_sources": [{"source": "HKLM", "reason": "PermissionError"}],
            "unavailable_fields": ["registry_run_keys"],
            "truncated": False,
            "note": "Point-in-time snapshot only.",
        },
    )

    config = tmp_path / "settings.toml"
    config.write_text("granted_level = 0\n", encoding="utf-8")
    db = tmp_path / "snap.db"

    assert main(["snapshot", "--db", str(db), "--config", str(config)]) == 1
    err = capsys.readouterr().err
    assert "needs permission level 1" in err

    assert main(["snapshot", "--db", str(db), "--config", str(config), "--allow-live"]) == 0
    out = capsys.readouterr().out
    assert "Live snapshot at 2026-12-09T01:15:00.000000Z" in out
    assert "Processes (1 of 1)" in out
    assert "Network unavailable: AccessDenied" in out
    assert "unavailable sources: HKLM (PermissionError)" in out

    with SQLiteStore(str(db)) as store:
        entries = store.audit_list(10)
        assert len(entries) == 4
        assert entries[-1]["tool"] == "live_processes" and entries[-1]["ok"] is False
        assert entries[0]["ok"] is True

