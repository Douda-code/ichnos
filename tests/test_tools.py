from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from ichnos.cli import main
from ichnos.config import Settings, load_settings
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.tools.registry import HANDLERS, MAX_ITEMS, TOOLS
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
        "hash_file", "signature_check", "yara_scan", "quarantine_file", "end_process",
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
    assert all(not TOOLS[name].implemented for name in (
        "live_processes", "live_connections", "startup_items", "scan_download_tags",
        "hash_file", "signature_check", "yara_scan", "quarantine_file", "end_process",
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
        planned = call_tool(store, _settings(tmp_path, 3), "hash_file", {"path": "file.exe"})
        denied = call_tool(store, _settings(tmp_path, 0), "live_processes", {})
        assert not planned.ok and planned.error == "tool is planned but not implemented"
        assert not denied.ok and denied.error == "needs permission level 1"
        entries = _audit(store)
        assert len(entries) == 2
        assert {item["tool"] for item in entries} == {"hash_file", "live_processes"}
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

