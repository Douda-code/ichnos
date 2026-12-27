from __future__ import annotations

import subprocess
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from ichnos.collectors.scheduled_tasks import (
    _decode_output,
    parse_scheduled_tasks_xml,
    read_scheduled_task_events,
)
from ichnos.ingest import ingest_scheduled_tasks
from ichnos.store.sqlite_store import SQLiteStore

NOW = datetime(2026, 12, 9, 1, 25, 0, tzinfo=timezone.utc)

_TASKS_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
  <!-- \\Updater\\Check -->
  <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <RegistrationInfo>
      <Author>CORP\\admin</Author>
    </RegistrationInfo>
    <Triggers>
      <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    </Triggers>
    <Principals>
      <Principal id="Author">
        <UserId>SYSTEM</UserId>
        <RunLevel>HighestAvailable</RunLevel>
      </Principal>
    </Principals>
    <Settings>
      <Enabled>true</Enabled>
    </Settings>
    <Actions Context="Author">
      <Exec>
        <Command>C:\\Tools\\updater.exe</Command>
        <Arguments>--silent</Arguments>
      </Exec>
    </Actions>
  </Task>
  <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <RegistrationInfo>
      <URI>\\Custom\\ScriptTask</URI>
    </RegistrationInfo>
    <Triggers>
      <TimeTrigger><StartBoundary>2026-12-09T01:00:00</StartBoundary></TimeTrigger>
    </Triggers>
    <Settings>
      <Enabled>false</Enabled>
    </Settings>
    <Actions Context="Author">
      <Exec>
        <Command>powershell.exe</Command>
        <Arguments>-NoProfile -File C:\\Scripts\\check.ps1</Arguments>
      </Exec>
    </Actions>
  </Task>
</Tasks>
"""


def test_parse_scheduled_tasks_xml_extracts_uri_comment_fallback_and_fields() -> None:
    events, malformed = parse_scheduled_tasks_xml(_TASKS_XML, host="HOST1", observed_at=NOW)

    assert malformed == []
    assert len(events) == 2

    first, second = events
    assert first.source == "scheduled_tasks"
    assert first.category == "scheduled_task"
    assert first.details["task_name"] == r"\Updater\Check"
    assert first.details["author"] == r"CORP\admin"
    assert first.details["run_as"] == "SYSTEM"
    assert first.details["run_level"] == "HighestAvailable"
    assert first.details["enabled"] == "true"
    assert first.details["triggers"] == ["LogonTrigger"]
    assert first.image == r"C:\Tools\updater.exe"
    assert first.command_line == r"C:\Tools\updater.exe --silent"

    assert second.details["task_name"] == r"\Custom\ScriptTask"
    assert second.details["enabled"] == "false"
    assert second.details["triggers"] == ["TimeTrigger"]
    assert second.image == "powershell.exe"


def test_read_scheduled_tasks_handles_empty_results_permission_error_and_malformed() -> None:
    empty_proc = SimpleNamespace(returncode=0, stdout=b"<?xml version='1.0'?><Tasks/>", stderr=b"")
    empty = read_scheduled_task_events(runner=lambda *a, **kw: empty_proc, now=lambda: NOW)
    assert empty.events == []
    assert empty.enumerated == 0
    assert empty.errors == []
    assert empty.malformed == []

    blank_proc = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
    blank = read_scheduled_task_events(runner=lambda *a, **kw: blank_proc, now=lambda: NOW)
    assert blank.events == [] and blank.errors == []

    denied_proc = SimpleNamespace(returncode=1, stdout=b"", stderr="ERROR: Access is denied.\r\n".encode("utf-8"))
    denied = read_scheduled_task_events(runner=lambda *a, **kw: denied_proc, encoding="utf-8", now=lambda: NOW)
    assert denied.events == []
    assert denied.errors == ["ERROR: Access is denied."]

    def raise_perm(*_a, **_kw):
        raise PermissionError("blocked")

    os_denied = read_scheduled_task_events(runner=raise_perm, now=lambda: NOW)
    assert os_denied.events == []
    assert os_denied.errors == ["schtasks execution failed: PermissionError"]

    def raise_timeout(*_a, **_kw):
        raise subprocess.TimeoutExpired(["schtasks"], 30)

    timed_out = read_scheduled_task_events(runner=raise_timeout, now=lambda: NOW)
    assert timed_out.events == []
    assert "timed out" in timed_out.errors[0]

    bad_proc = SimpleNamespace(returncode=0, stdout=b"<Tasks><broken", stderr=b"")
    malformed = read_scheduled_task_events(runner=lambda *a, **kw: bad_proc, encoding="utf-8", now=lambda: NOW)
    assert malformed.events == []
    assert len(malformed.malformed) == 1


def test_read_scheduled_tasks_decodes_utf16_and_deduplicates_on_ingest() -> None:
    utf16_bytes = _TASKS_XML.encode("utf-16")
    proc = SimpleNamespace(returncode=0, stdout=utf16_bytes, stderr=b"")
    result = read_scheduled_task_events(runner=lambda *a, **kw: proc, now=lambda: NOW)
    assert result.enumerated == 2

    store = SQLiteStore()
    with patch("ichnos.ingest.read_scheduled_task_events", return_value=result):
        first_run = ingest_scheduled_tasks(store)
        second_run = ingest_scheduled_tasks(store)
    assert first_run.inserted == 2 and first_run.duplicates == 0 and first_run.scanned == 2
    assert second_run.inserted == 0 and second_run.duplicates == 2


def test_scheduled_task_output_decoding_is_explicit_for_utf8_and_utf16() -> None:
    text = "<Tasks><Name>café</Name></Tasks>"
    assert _decode_output(text.encode("utf-8"), "utf-8") == text
    assert _decode_output(text.encode("utf-16"), "mbcs") == text


def test_scheduled_task_state_snapshots_retain_prior_observation() -> None:
    first, _ = parse_scheduled_tasks_xml(
        _TASKS_XML,
        host="HOST1",
        observed_at=NOW,
    )
    changed_xml = _TASKS_XML.replace("<Enabled>true</Enabled>", "<Enabled>false</Enabled>")
    later, _ = parse_scheduled_tasks_xml(
        changed_xml,
        host="HOST1",
        observed_at=NOW.replace(second=1),
    )
    first_task = next(event for event in first if event.details["task_name"] == r"\Updater\Check")
    later_task = next(event for event in later if event.details["task_name"] == r"\Updater\Check")

    assert first_task.details["enabled"] == "true"
    assert later_task.details["enabled"] == "false"
    with SQLiteStore() as store:
        assert store.add_new([first_task, later_task]) == (2, 0)
