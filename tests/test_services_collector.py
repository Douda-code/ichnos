from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

import psutil

from ichnos.collectors.services import ServiceReadResult, read_service_events
from ichnos.ingest import ingest_services
from ichnos.store.sqlite_store import SQLiteStore

NOW = datetime(2026, 12, 9, 1, 25, 0, tzinfo=timezone.utc)


class _FakeService:
    def __init__(
        self,
        name: str | Exception,
        *,
        display_name: str | Exception = "Display",
        binpath: str | Exception = r'"C:\Tools\svc.exe" --run',
        username: str | Exception = "LocalSystem",
        start_type: str | Exception = "automatic",
        status: str | Exception = "running",
        pid: int | None | Exception = 444,
    ) -> None:
        self._values = {
            "name": name,
            "display_name": display_name,
            "binpath": binpath,
            "username": username,
            "start_type": start_type,
            "status": status,
            "pid": pid,
        }

    def _get(self, key: str):
        val = self._values[key]
        if isinstance(val, Exception):
            raise val
        return val

    def name(self):
        return self._get("name")

    def display_name(self):
        return self._get("display_name")

    def binpath(self):
        return self._get("binpath")

    def username(self):
        return self._get("username")

    def start_type(self):
        return self._get("start_type")

    def status(self):
        return self._get("status")

    def pid(self):
        return self._get("pid")


def test_read_service_events_enumerates_and_handles_per_field_access_denied() -> None:
    services = [
        _FakeService("CustomSvc"),
        _FakeService(
            "ProtectedSvc",
            binpath=psutil.AccessDenied("ProtectedSvc"),
            username=psutil.AccessDenied("ProtectedSvc"),
            pid=None,
            status="stopped",
        ),
        _FakeService(psutil.NoSuchProcess(pid=0)),
    ]

    result = read_service_events(service_iter=lambda: services, now=lambda: NOW)

    assert len(result.events) == 2
    assert result.enumerated == 2
    assert result.skipped == 1
    assert result.errors == []

    first, second = result.events
    assert first.source == "windows_services"
    assert first.category == "service_entry"
    assert first.image == r"C:\Tools\svc.exe"
    assert first.command_line == r'"C:\Tools\svc.exe" --run'
    assert first.pid == 444
    assert first.user == "LocalSystem"
    assert first.details["service_name"] == "CustomSvc"
    assert first.details["start_type"] == "automatic"
    assert first.details["status"] == "running"

    assert second.details["service_name"] == "ProtectedSvc"
    assert second.image is None
    assert second.details["unavailable_fields"] == ["binpath", "username"]


def test_read_service_events_handles_empty_results_and_permission_failure() -> None:
    empty = read_service_events(service_iter=lambda: [], now=lambda: NOW)
    assert empty == ServiceReadResult(events=[], enumerated=0, skipped=0, errors=[])

    def deny():
        raise PermissionError("OpenSCManager access denied")

    denied = read_service_events(service_iter=deny, now=lambda: NOW)
    assert denied.events == []
    assert denied.enumerated == 0
    assert denied.errors == ["service enumeration failed: PermissionError"]


def test_read_service_events_respects_max_events_and_deduplicates_on_ingest() -> None:
    services = [_FakeService(f"Svc{i}") for i in range(3)]
    capped = read_service_events(max_events=2, service_iter=lambda: services, now=lambda: NOW)
    assert len(capped.events) == 2
    assert capped.errors == ["max_events reached"]

    store = SQLiteStore()
    with patch("ichnos.ingest.read_service_events", return_value=capped):
        first_run = ingest_services(store)
        second_run = ingest_services(store)
    assert first_run.inserted == 2 and first_run.duplicates == 0 and first_run.scanned == 2
    assert second_run.inserted == 0 and second_run.duplicates == 2


def test_service_state_snapshots_preserve_point_in_time_history() -> None:
    first = read_service_events(
        service_iter=lambda: [_FakeService("ChangingSvc", status="running")],
        now=lambda: NOW,
    ).events[0]
    later = read_service_events(
        service_iter=lambda: [_FakeService("ChangingSvc", status="stopped")],
        now=lambda: NOW.replace(second=1),
    ).events[0]
    returned = read_service_events(
        service_iter=lambda: [_FakeService("ChangingSvc", status="running")],
        now=lambda: NOW.replace(second=2),
    ).events[0]

    assert first.details["status"] == "running"
    assert later.details["status"] == "stopped"
    assert returned.details["status"] == "running"
    assert len({first.event_id, later.event_id, returned.event_id}) == 3
    with SQLiteStore() as store:
        assert store.add_new([first, later, returned]) == (3, 0)
        assert [event.details["status"] for event in store.events_for_source("windows_services")] == [
            "running",
            "stopped",
            "running",
        ]
