from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from ichnos.collectors.winlog import parse_winlog_xml, read_winlog_events
from ichnos.collectors.sysmon import ReadResult
from ichnos.ingest import IngestReport, ingest_winlog
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.windows import system_tool_path
from datetime import datetime, timezone

_NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'
_LOG_NS = "http://manifests.microsoft.com/win/2004/08/windows/eventlog"


def _wrap(
    event_id: int,
    record_id: int,
    *,
    channel: str = "Security",
    user_data: str | None = None,
    system_time: str = "2026-10-25T21:52:15.9370530Z",
    security_sid: str = "S-1-5-18",
) -> str:
    data = user_data or f'<LogFileCleared xmlns="{_LOG_NS}" />'
    return f"""<Event {_NS}>
  <System>
    <EventID>{event_id}</EventID>
    <TimeCreated SystemTime="{system_time}" />
    <EventRecordID>{record_id}</EventRecordID>
    <Channel>{channel}</Channel>
    <Computer>HOST1</Computer>
    <Security UserID="{security_sid}" />
  </System>
  <UserData>{data}</UserData>
</Event>"""


def _security_fields() -> str:
    return f'''<LogFileCleared xmlns="{_LOG_NS}">
      <SubjectUserSid>S-1-5-21-111</SubjectUserSid>
      <SubjectUserName>analyst</SubjectUserName>
      <SubjectDomainName>LAB</SubjectDomainName>
      <SubjectLogonId>0x1234</SubjectLogonId>
      <ClientProcessId>4321</ClientProcessId>
      <ClientProcessStartKey>987654</ClientProcessStartKey>
    </LogFileCleared>'''


def _system_fields(backup_path: str = "") -> str:
    return f'''<LogFileCleared xmlns="{_LOG_NS}">
      <SubjectUserName>operator</SubjectUserName>
      <SubjectDomainName>LAB</SubjectDomainName>
      <Channel>Application</Channel>
      <BackupPath>{backup_path}</BackupPath>
      <ClientProcessId>5678</ClientProcessId>
      <ClientProcessStartKey>123456</ClientProcessStartKey>
    </LogFileCleared>'''


def test_event_1102_maps_user_and_actor_details_without_process_fields() -> None:
    xml = _wrap(1102, 70, user_data=_security_fields())
    event = parse_winlog_xml(xml)

    assert event is not None
    assert event.category == "log_cleared"
    assert event.source == "windows_eventlog"
    assert event.source_event_id == 1102
    assert event.host == "HOST1"
    assert event.user == "analyst"
    assert event.details["cleared_channel"] == "Security"
    assert event.details["actor_sid"] == "S-1-5-21-111"
    assert event.details["actor_domain"] == "LAB"
    assert event.details["logon_id"] == "0x1234"
    assert event.details["client_pid"] == "4321"
    assert event.details["client_process_start_key"] == "987654"
    assert event.details["event_channel"] == "Security"
    assert event.pid is None
    assert event.image is None
    assert event.process_guid is None
    assert event.raw == xml


def test_event_104_uses_system_security_sid_and_omits_empty_backup_path() -> None:
    event = parse_winlog_xml(_wrap(104, 71, channel="System", user_data=_system_fields()))

    assert event is not None
    assert event.details["cleared_channel"] == "Application"
    assert event.details["actor_sid"] == "S-1-5-18"
    assert event.details["client_pid"] == "5678"
    assert event.details["event_channel"] == "System"
    assert "backup_path" not in event.details


def test_unrelated_event_id_and_malformed_or_missing_fields() -> None:
    assert parse_winlog_xml(_wrap(999, 72)) is None
    with pytest.raises(ValueError, match="malformed"):
        parse_winlog_xml("<Event><bad")
    with pytest.raises(ValueError, match="UserData"):
        parse_winlog_xml(_wrap(1102, 73).replace("<UserData>", "<Ignored>").replace("</UserData>", "</Ignored>"))
    with pytest.raises(ValueError, match="Computer"):
        parse_winlog_xml(_wrap(1102, 74).replace("<Computer>HOST1</Computer>", ""))
    with pytest.raises(ValueError, match="EventRecordID"):
        parse_winlog_xml(_wrap(1102, 75).replace("<EventRecordID>75</EventRecordID>", ""))
    with pytest.raises(ValueError, match="SystemTime"):
        parse_winlog_xml(_wrap(1102, 76).replace(' SystemTime="2026-10-25T21:52:15.9370530Z"', ""))


def test_system_time_precision_and_event_id_determinism() -> None:
    xml = _wrap(1102, 77, user_data=_security_fields())
    first = parse_winlog_xml(xml)
    same = parse_winlog_xml(xml)
    changed = parse_winlog_xml(
        _wrap(
            1102,
            77,
            user_data=_security_fields(),
            system_time="2026-10-25T21:52:16.9370530Z",
        )
    )
    assert first is not None and same is not None and changed is not None
    assert first.timestamp.isoformat(timespec="microseconds") == "2026-10-25T21:52:15.937053+00:00"
    assert first.event_id == same.event_id
    assert first.event_id == "winlog:HOST1:Security:77:20261025T2152159370530Z"
    assert changed.event_id != first.event_id


def test_reader_runs_both_exact_queries_and_keeps_success_when_other_fails() -> None:
    system_xml = _wrap(104, 81, channel="System", user_data=_system_fields())
    security_failure = MagicMock(returncode=5, stdout="", stderr="Access is denied")
    system_success = MagicMock(returncode=0, stdout=system_xml, stderr="")
    with patch(
        "ichnos.collectors.winlog.subprocess.run",
        side_effect=[security_failure, system_success],
    ) as run:
        result = read_winlog_events(max_events=25, encoding="utf-8")

    assert len(result.events) == 1
    assert result.events[0].source_event_id == 104
    assert result.malformed == ["Security: Access is denied"]
    assert run.call_args_list[0].args[0] == [
        system_tool_path("wevtutil"), "qe", "Security",
        "/q:*[System[(EventID=1102) and EventRecordID > 0]]",
        "/f:xml", "/rd:false", "/c:25",
    ]
    assert run.call_args_list[1].args[0] == [
        system_tool_path("wevtutil"), "qe", "System",
        "/q:*[System[(EventID=104) and EventRecordID > 0]]",
        "/f:xml", "/rd:false", "/c:25",
    ]
    for call in run.call_args_list:
        assert call.kwargs["shell"] is False
        assert call.kwargs["timeout"] == 30
        assert call.kwargs["encoding"] == "utf-8"


def test_ingest_winlog_uses_store_add_new() -> None:
    event = Event(
        event_id="winlog:HOST1:Security:1:time",
        timestamp=datetime(2026, 10, 25, tzinfo=timezone.utc),
        host="HOST1",
        source="windows_eventlog",
        source_event_id=1102,
        category="log_cleared",
    )
    fake_result = ReadResult(events=[event], unsupported=0, malformed=[])
    store = SQLiteStore()
    with patch("ichnos.ingest.read_winlog_events", return_value=fake_result):
        report = ingest_winlog(store)
    assert isinstance(report, IngestReport)
    assert report.inserted == 1
    assert store.get(event.event_id) == event
