from __future__ import annotations

import socket
from datetime import datetime, timezone
from types import SimpleNamespace

import psutil

from ichnos.live import (
    _ACCESS_DENIED,
    POINT_IN_TIME_NOTE,
    snapshot_connections,
    snapshot_processes,
    snapshot_startup_items,
)

NOW = datetime(2026, 12, 9, 1, 15, 0, tzinfo=timezone.utc)


class _FakeProc:
    def __init__(self, info: dict[str, object] | Exception) -> None:
        self._info = info

    @property
    def info(self) -> dict[str, object]:
        if isinstance(self._info, Exception):
            raise self._info
        return self._info


def test_snapshot_processes_bounds_sorts_normalizes_and_reports_unavailable() -> None:
    procs = [
        _FakeProc(
            {
                "pid": 300,
                "ppid": 100,
                "name": "tool.exe",
                "exe": r"C:\Tools\tool.exe",
                "username": r"HOST\user",
                "create_time": 1765242000.0,
                "status": "running",
                "cmdline": [r"C:\Tools\tool.exe", "--token=SECRET_ARG"],
            }
        ),
        _FakeProc(
            {
                "pid": 100,
                "ppid": 4,
                "name": "system-helper\n",
                "exe": "<unknown process>",
                "username": _ACCESS_DENIED,
                "create_time": _ACCESS_DENIED,
                "status": "running",
                "cmdline": _ACCESS_DENIED,
            }
        ),
        _FakeProc(psutil.NoSuchProcess(pid=999)),
        _FakeProc(
            {
                "pid": 400,
                "ppid": 100,
                "name": "extra.exe",
                "exe": r"C:\Tools\extra.exe",
                "username": r"HOST\user",
                "create_time": 1765242005.0,
                "status": "running",
                "cmdline": ["extra.exe"],
            }
        ),
    ]

    result = snapshot_processes(limit=2, process_iter=lambda *a, **kw: procs, now=lambda: NOW)

    assert result["snapshot_time_utc"] == "2026-12-09T01:15:00.000000Z"
    assert result["point_in_time"] is True
    assert result["total_observed"] == 3
    assert result["exited_during_scan"] == 1
    assert result["truncated"] is True
    assert result["note"] == POINT_IN_TIME_NOTE

    items = result["items"]
    assert [item["pid"] for item in items] == [100, 300]
    assert items[0]["name"] == "system-helper"
    assert items[0]["exe"] is None
    assert items[0]["username"] is None
    assert items[0]["command_name"] is None
    assert items[0]["unavailable_fields"] == ["command_name", "create_time_utc", "exe", "username"]

    assert items[1]["command_name"] == "tool.exe"
    assert "SECRET_ARG" not in str(result)
    assert set(result["unavailable_fields"]) == {"command_name", "create_time_utc", "exe", "username"}


def test_snapshot_connections_separates_listeners_resolves_pids_and_bounds() -> None:
    raw = [
        SimpleNamespace(
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
            laddr=("127.0.0.1", 5000),
            raddr=(),
            status="LISTEN",
            pid=101,
        ),
        SimpleNamespace(
            family=socket.AF_INET,
            type=socket.SOCK_DGRAM,
            laddr=("0.0.0.0", 5353),
            raddr=(),
            status="NONE",
            pid=None,
        ),
        SimpleNamespace(
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
            laddr=("10.0.0.5", 51234),
            raddr=("203.0.113.10", 443),
            status="ESTABLISHED",
            pid=202,
        ),
        SimpleNamespace(
            family=socket.AF_INET6,
            type=socket.SOCK_STREAM,
            laddr=("::1", 51235),
            raddr=("::1", 8443),
            status="ESTABLISHED",
            pid=303,
        ),
    ]

    def fake_proc(pid: int):
        if pid == 101:
            return SimpleNamespace(name=lambda: "listener.exe")
        if pid == 202:
            return SimpleNamespace(name=lambda: "browser.exe")
        raise psutil.AccessDenied(pid)

    result = snapshot_connections(
        limit=1,
        net_connections=lambda: raw,
        process_factory=fake_proc,
        now=lambda: NOW,
    )

    assert result["snapshot_time_utc"] == "2026-12-09T01:15:00.000000Z"
    assert result["total_connections"] == 2
    assert result["total_listeners"] == 2
    assert result["truncated"] is True
    assert result["unavailable_reason"] is None

    assert len(result["connections"]) == 1
    assert result["connections"][0]["pid"] == 202
    assert result["connections"][0]["process_name"] == "browser.exe"
    assert result["connections"][0]["remote_address"] == "203.0.113.10"
    assert result["connections"][0]["remote_port"] == 443

    assert len(result["listeners"]) == 1
    assert result["listeners"][0]["pid"] is None
    assert result["listeners"][0]["protocol"] == "udp"
    assert result["listeners"][0]["unavailable_fields"] == ["pid", "process_name"]
    assert set(result["unavailable_fields"]) == {"pid", "process_name"}


def test_snapshot_connections_handles_access_denied_gracefully() -> None:
    def deny():
        raise psutil.AccessDenied()

    result = snapshot_connections(net_connections=deny, now=lambda: NOW)
    assert result["connections"] == []
    assert result["listeners"] == []
    assert result["unavailable_fields"] == ["connections", "listeners"]
    assert result["unavailable_reason"] == "AccessDenied"
    assert result["truncated"] is False


def test_snapshot_startup_items_merges_registry_and_folder_without_reading_contents(tmp_path) -> None:
    user_dir = tmp_path / "user_startup"
    user_dir.mkdir()
    (user_dir / "helper.lnk").write_bytes(b"SECRET_BINARY_NEVER_READ")
    (user_dir / "desktop.ini").write_text("[LocalizedFileNames]\n", encoding="utf-8")
    (user_dir / "subdir").mkdir()
    missing_dir = tmp_path / "missing_startup"

    reg_items = [
        {
            "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "scope": "user",
            "kind": "registry",
            "name": "Updater",
            "value": r'"C:\Tools\updater.exe" --background',
            "unavailable_fields": [],
        },
        {
            "location": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            "scope": "machine",
            "kind": "registry",
            "name": "Agent",
            "value": r"C:\Program Files\Agent\agent.exe",
            "unavailable_fields": [],
        },
    ]

    result = snapshot_startup_items(
        limit=2,
        registry_reader=lambda: (
            reg_items,
            [{"source": r"HKLM\...\RunOnce", "reason": "PermissionError"}],
            {"registry_run_keys"},
        ),
        startup_dirs=[
            ("user", "user_startup_folder", user_dir),
            ("machine", "all_users_startup_folder", missing_dir),
        ],
        now=lambda: NOW,
    )

    assert result["snapshot_time_utc"] == "2026-12-09T01:15:00.000000Z"
    assert result["total_observed"] == 3
    assert result["truncated"] is True
    assert len(result["items"]) == 2
    assert "SECRET_BINARY_NEVER_READ" not in str(result)
    assert all(item["name"] != "desktop.ini" for item in result["items"])
    assert result["unavailable_sources"] == [{"source": r"HKLM\...\RunOnce", "reason": "PermissionError"}]
    assert result["unavailable_fields"] == ["registry_run_keys"]


def test_point_in_time_note_avoids_verdict_words() -> None:
    lowered = POINT_IN_TIME_NOTE.lower()
    for word in ("malicious", "attack", "overrode", "overrid", "allowed", "virus", "infected", "safe"):
        assert word not in lowered
