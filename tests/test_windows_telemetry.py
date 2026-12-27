from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from ichnos.collectors.eventlog import read_oldest_channel_record
from ichnos.collectors.windows_telemetry import (
    collect_audit_policy_states,
    parse_powershell_xml,
    parse_security_system_xml,
    read_powershell_events,
    read_security_events,
)

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def _event(
    event_id: int,
    channel: str,
    fields: dict[str, str],
    *,
    time: str = "2026-10-25T21:52:15.9370530Z",
) -> str:
    data = "".join(f'<Data Name="{name}">{value}</Data>' for name, value in fields.items())
    return f"""<Event xmlns="{NS}">
      <System><Provider Name="test"/><EventID>{event_id}</EventID>
      <TimeCreated SystemTime="{time}"/><EventRecordID>42</EventRecordID>
      <Channel>{channel}</Channel><Computer>HOST1</Computer>
      <Execution ProcessID="1234" ThreadID="4567"/><Security UserID="S-1-5-18"/></System>
      <EventData>{data}</EventData>
    </Event>"""


def test_powershell_4104_maps_bounded_script_and_provenance() -> None:
    xml = _event(
        4104,
        "Microsoft-Windows-PowerShell/Operational",
        {
            "ScriptBlockText": "Get-Process; " + ("x" * 9000),
            "ScriptBlockId": "block-1",
            "Path": "C:\\Users\\alice\\script.ps1",
            "MessageNumber": "1",
            "MessageTotal": "1",
        },
        time="2026-10-25T23:52:15.9370530+02:00",
    )
    event = parse_powershell_xml(xml)
    assert event is not None
    assert event.source == "powershell_operational"
    assert event.source_event_id == 4104
    assert event.category == "powershell_script_block"
    assert event.timestamp.isoformat(timespec="seconds") == "2026-10-25T21:52:15+00:00"
    assert event.pid == 1234
    assert event.details["script_block_id"] == "block-1"
    assert event.details["script_text_length"] == "9013"
    assert event.details["script_text_truncated"] == "true"
    assert len(event.command_line or "") <= 8000
    assert event.raw == xml


@pytest.mark.parametrize(
    ("event_id", "channel", "fields", "category"),
    [
        (4624, "Security", {"TargetUserName": "alice", "LogonType": "10", "IpAddress": "192.0.2.1"}, "security_logon"),
        (4625, "Security", {"TargetUserName": "alice", "Status": "0xc000006d"}, "security_logon_failure"),
        (4688, "Security", {"NewProcessId": "0x00001000", "NewProcessName": "C:\\Windows\\cmd.exe", "CommandLine": "cmd /c whoami"}, "security_process_create"),
        (4697, "Security", {"ServiceName": "Example", "ServiceFileName": "C:\\Temp\\svc.exe"}, "security_service_install"),
        (4698, "Security", {"TaskName": "\\Example\\Task", "ClientProcessId": "22"}, "security_task_create"),
        (4720, "Security", {"TargetUserName": "newuser", "TargetSid": "S-1-5-21"}, "security_account_create"),
        (4732, "Security", {"MemberName": "newuser", "TargetUserName": "Administrators"}, "security_group_member_add"),
        (7045, "System", {"ServiceName": "Example", "ImagePath": "C:\\Temp\\svc.exe"}, "system_service_install"),
    ],
)
def test_selected_security_and_system_event_mappings(event_id, channel, fields, category) -> None:
    event = parse_security_system_xml(_event(event_id, channel, fields))
    assert event is not None
    assert event.source_event_id == event_id
    assert event.category == category
    assert event.host == "HOST1"
    assert event.details["event_channel"] == channel
    assert event.raw.startswith("<Event")
    if event_id == 4688:
        assert event.pid == 4096
        assert event.image == "C:\\Windows\\cmd.exe"
        assert event.command_line == "cmd /c whoami"


def test_unsupported_wrong_channel_and_malformed_events_are_not_mapped() -> None:
    assert parse_security_system_xml(_event(999, "Security", {})) is None
    assert parse_powershell_xml(_event(4104, "System", {"ScriptBlockText": "x"})) is None
    with pytest.raises(ValueError, match="malformed"):
        parse_security_system_xml("<Event><broken")
    with pytest.raises(ValueError, match="Channel"):
        parse_security_system_xml(_event(4624, "Security", {}).replace("<Channel>Security</Channel>", ""))
    with pytest.raises(ValueError, match="TimeCreated"):
        parse_security_system_xml(_event(7045, "System", {}, time="2026-10-25T21:52:15"))


def test_raw_evidence_is_bounded_and_truncation_is_explicit() -> None:
    xml = _event(4104, "Microsoft-Windows-PowerShell/Operational", {"ScriptBlockText": "x" * 70000})
    event = parse_powershell_xml(xml)
    assert event is not None
    assert len(event.raw) == 65536
    assert event.details["raw_xml_truncated"] == "true"
    assert len(event.command_line or "") == 8000


def test_reader_handles_access_denied_and_preserves_encoding_arguments() -> None:
    with patch(
        "ichnos.collectors.windows_telemetry.subprocess.run",
        return_value=SimpleNamespace(returncode=5, stdout="", stderr="Access is denied"),
    ) as run:
        with pytest.raises(OSError, match="Access is denied"):
            read_security_events(encoding="utf-8")
    assert run.call_args.kwargs["encoding"] == "utf-8"
    assert run.call_args.kwargs["errors"] == "replace"
    assert run.call_args.kwargs["shell"] is False
    assert run.call_args.kwargs["timeout"] == 30

    xml = _event(4104, "Microsoft-Windows-PowerShell/Operational", {"ScriptBlockText": "Write-Output café"})
    with patch(
        "ichnos.collectors.windows_telemetry.subprocess.run",
        return_value=SimpleNamespace(returncode=0, stdout=xml, stderr=""),
    ):
        result = read_powershell_events(max_events=10, encoding="utf-8")
    assert result.events[0].command_line == "Write-Output café"
    assert result.metadata["limit_reached"] is False


def test_oldest_channel_query_reports_known_empty_and_failed_states() -> None:
    oldest = _event(1, "Security", {}, time="2026-01-02T03:04:05.1234567Z")
    known = read_oldest_channel_record(
        "Security",
        runner=lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout=oldest, stderr=""),
        encoding="utf-8",
    )
    assert known["status"] == "known"
    assert known["oldest_record_id"] == 42
    assert known["oldest_timestamp"] == "2026-01-02T03:04:05.123Z"

    empty = read_oldest_channel_record(
        "System",
        runner=lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    assert empty["status"] == "empty"

    denied = read_oldest_channel_record(
        "Security",
        runner=lambda *_args, **_kwargs: SimpleNamespace(returncode=5, stdout="", stderr="Access is denied"),
    )
    assert denied["status"] == "unknown"
    assert denied["error"] == "Access is denied"


def test_security_audit_policy_reader_is_read_only_and_maps_enabled_flags() -> None:
    output = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting\n"
        "HOST1,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure\n"
    )
    states = collect_audit_policy_states(
        runner=lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout=output, stderr=""),
        encoding="utf-8",
    )
    assert states["Logon"]["status"] == "enabled"
    assert states["Logon"]["success_enabled"] is True
    assert states["Logon"]["failure_enabled"] is True
    assert states["Process Creation"]["status"] == "enabled"
    assert states["Process Creation"]["success_enabled"] is True
