from __future__ import annotations

from datetime import timezone
from unittest.mock import MagicMock, patch

import pytest

from ichnos.collectors.sysmon import parse_sysmon_xml, read_sysmon_events

_NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'


def _wrap(event_id: int, record_id: int, body: str, system_time: str | None = None) -> str:
        if system_time is None:
            system_time = "2026-10-22T20:42:04.9210000Z"
        time_created = (
                f'    <TimeCreated SystemTime="{system_time}" />\n' if system_time is not None else ""
        )
        return f"""<Event {_NS}>
    <System>
        <EventID>{event_id}</EventID>
        <Computer>HOST1</Computer>
        <EventRecordID>{record_id}</EventRecordID>
{time_created}  </System>
    <EventData>
{body}
    </EventData>
</Event>"""


def _data(name: str, value: str) -> str:
    return f'    <Data Name="{name}">{value}</Data>'


def test_event1_process_create_full_mapping() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("ProcessGuid", "{p}"),
            _data("ProcessId", "4242"),
            _data("Image", r"C:\cmd.exe"),
            _data("CommandLine", "cmd /c dir"),
            _data("User", r"CORP\alice"),
            _data("ParentProcessGuid", "{parent}"),
            _data("ParentImage", "explorer.exe"),
            _data(
                "Hashes",
                "MD5=md5val,SHA256=sha256val,IMPHASH=impval",
            ),
            _data("ParentCommandLine", "explorer"),
            _data("CurrentDirectory", "C:\\"),
            _data("IntegrityLevel", "Medium"),
            _data("LogonId", "0x3e7"),
            _data("OriginalFileName", "Cmd.Exe"),
        ]
    )
    xml = _wrap(1, 1001, body)
    ev = parse_sysmon_xml(xml)
    assert ev is not None
    assert ev.event_id == "sysmon:HOST1:1001:20261022T2042049210000Z"
    assert ev.category == "process_create"
    assert ev.source == "sysmon"
    assert ev.source_event_id == 1
    assert ev.host == "HOST1"
    assert ev.process_guid == "{p}"
    assert ev.pid == 4242
    assert ev.image == r"C:\cmd.exe"
    assert ev.command_line == "cmd /c dir"
    assert ev.user == r"CORP\alice"
    assert ev.parent_guid == "{parent}"
    assert ev.parent_image == "explorer.exe"
    assert ev.file_hash == "sha256val"
    assert ev.details["MD5"] == "md5val"
    assert ev.details["IMPHASH"] == "impval"
    assert ev.details["ParentCommandLine"] == "explorer"
    assert ev.details["CurrentDirectory"] == "C:\\"
    assert ev.details["IntegrityLevel"] == "Medium"
    assert "Hashes" not in ev.details
    assert ev.raw == xml


@pytest.mark.parametrize(
    ("event_id", "category", "extra", "expected_details"),
    [
        (
            3,
            "network_connect",
            [
                _data("DestinationIp", "10.0.0.5"),
                _data("DestinationPort", "443"),
                _data("DestinationHostname", "example.com"),
                _data("Protocol", "tcp"),
            ],
            {
                "DestinationIp": "10.0.0.5",
                "DestinationPort": "443",
                "DestinationHostname": "example.com",
                "Protocol": "tcp",
            },
        ),
        (
            11,
            "file_create",
            [_data("TargetFilename", r"C:\temp\evil.exe")],
            {"TargetFilename": r"C:\temp\evil.exe"},
        ),
        (
            22,
            "dns_query",
            [
                _data("QueryName", "bad.example"),
                _data("QueryResults", "1.2.3.4"),
            ],
            {"QueryName": "bad.example", "QueryResults": "1.2.3.4"},
        ),
    ],
)
def test_events_3_11_22(
    event_id: int,
    category: str,
    extra: list[str],
    expected_details: dict[str, str],
) -> None:
    common = [
        _data("UtcTime", "2026-10-22 21:00:00.000"),
        _data("ProcessGuid", "{g}"),
        _data("ProcessId", "99"),
        _data("Image", "proc.exe"),
        _data("User", r"CORP\bob"),
    ]
    xml = _wrap(event_id, 2000 + event_id, "\n".join(common + extra))
    ev = parse_sysmon_xml(xml)
    assert ev is not None
    assert ev.category == category
    assert ev.process_guid == "{g}"
    assert ev.pid == 99
    assert ev.image == "proc.exe"
    assert ev.user == r"CORP\bob"
    assert ev.command_line is None
    for key, val in expected_details.items():
        assert ev.details[key] == val


def test_event15_zone_identifier_stream_double_spaces() -> None:
    contents = (
        "[ZoneTransfer]  ZoneId=3  "
        "ReferrerUrl=https://ref.example/path?token=SECRET  "
        "HostUrl=https://download.example/file.exe?token=SECRET#frag"
    )
    body = "\n".join(
        [
            _data("RuleName", "-"),
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("ProcessGuid", "{g15}"),
            _data("ProcessId", "123"),
            _data("Image", r"C:\proc.exe"),
            _data("TargetFilename", r"C:\Users\x\Downloads\a.exe:Zone.Identifier"),
            _data("CreationUtcTime", "2026-10-22 20:59:59.000"),
            _data("Hash", "MD5=md5v,SHA256=sha15,IMPHASH=imp15"),
            _data("Contents", contents),
            _data("User", r"CORP\alice"),
        ]
    )
    ev = parse_sysmon_xml(_wrap(15, 1501, body))
    assert ev is not None
    assert ev.category == "file_stream"
    assert ev.file_hash is None
    assert ev.details["stream_sha256"] == "sha15"
    assert ev.details["target_file"] == r"C:\Users\x\Downloads\a.exe"
    assert ev.details["stream_name"] == "Zone.Identifier"
    assert ev.details["zone_id"] == "3"
    assert ev.details["referrer_url"] == "https://ref.example/path"
    assert ev.details["host_url"] == "https://download.example/file.exe"


def test_event15_plain_file_hash_and_dash_contents() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("ProcessGuid", "{g15}"),
            _data("ProcessId", "321"),
            _data("Image", r"C:\proc.exe"),
            _data("TargetFilename", r"C:\Users\x\Downloads\a.exe"),
            _data("CreationUtcTime", "2026-10-22 20:59:59.000"),
            _data("Hash", "MD5=md5v,SHA256=sha-file,IMPHASH=imp15"),
            _data("Contents", "-"),
            _data("User", r"CORP\alice"),
        ]
    )
    ev = parse_sysmon_xml(_wrap(15, 1502, body))
    assert ev is not None
    assert ev.category == "file_stream"
    assert ev.file_hash == "sha-file"
    assert "stream_name" not in ev.details
    assert ev.details["contents"] == "-"


def test_event15_zone_transfer_newline_separated_contents() -> None:
    contents = "\n".join(
        [
            "[ZoneTransfer]",
            "ZoneId=2",
            "ReferrerUrl=https://ref.example/path?x=1",
            "HostUrl=https://download.example/file.exe?y=2",
        ]
    )
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("TargetFilename", r"C:\Users\x\Downloads\a.exe:Zone.Identifier"),
            _data("Hash", "SHA256=sha15"),
            _data("Contents", contents),
        ]
    )
    ev = parse_sysmon_xml(_wrap(15, 1503, body))
    assert ev is not None
    assert ev.details["zone_id"] == "2"
    assert ev.details["referrer_url"] == "https://ref.example/path"
    assert ev.details["host_url"] == "https://download.example/file.exe"


def test_event15_zone_transfer_token_not_present_in_details() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("TargetFilename", r"C:\Users\x\Downloads\a.exe:Zone.Identifier"),
            _data("Hash", "SHA256=sha15"),
            _data(
                "Contents",
                "[ZoneTransfer]  ReferrerUrl=https://ref.example/path?token=SECRET  "
                "HostUrl=https://download.example/file.exe?token=SECRET",
            ),
        ]
    )
    ev = parse_sysmon_xml(_wrap(15, 1504, body))
    assert ev is not None
    detail_blob = "\n".join(ev.details.values())
    assert "SECRET" not in detail_blob
    assert "token=" not in detail_blob


def test_event13_registry_set_run_key_value_mapping() -> None:
    body = "\n".join(
        [
            _data("RuleName", "T1060,RunKey"),
            _data("EventType", "SetValue"),
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("ProcessGuid", "{rg13}"),
            _data("ProcessId", "441"),
            _data("Image", r"C:\Windows\System32\reg.exe"),
            _data(
                "TargetObject",
                r"HKU\S-1-5-21-111\Software\Microsoft\Windows\CurrentVersion\Run\SomeValue",
            ),
            _data("Details", r"\"C:\Temp\tool.exe\" --arg1"),
            _data("User", r"CORP\analyst"),
        ]
    )
    ev = parse_sysmon_xml(_wrap(13, 1301, body))
    assert ev is not None
    assert ev.category == "registry_set"
    assert ev.process_guid == "{rg13}"
    assert ev.pid == 441
    assert ev.image == r"C:\Windows\System32\reg.exe"
    assert ev.user == r"CORP\analyst"
    assert ev.details["event_type"] == "SetValue"
    assert (
        ev.details["target_object"]
        == r"HKU\S-1-5-21-111\Software\Microsoft\Windows\CurrentVersion\Run\SomeValue"
    )
    assert ev.details["rule_name"] == "T1060,RunKey"
    assert ev.details["value_data"] == r"\"C:\Temp\tool.exe\" --arg1"


def test_event12_registry_change_delete_value_without_details() -> None:
    body = "\n".join(
        [
            _data("RuleName", "Context,DeviceConnectedOrUpdated"),
            _data("EventType", "DeleteValue"),
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("ProcessGuid", "{rg12}"),
            _data("ProcessId", "442"),
            _data("Image", r"C:\Windows\System32\reg.exe"),
            _data(
                "TargetObject",
                r"HKU\S-1-5-21-111\Software\Microsoft\Windows\CurrentVersion\Run\OldValue",
            ),
            _data("User", r"CORP\analyst"),
        ]
    )
    ev = parse_sysmon_xml(_wrap(12, 1201, body))
    assert ev is not None
    assert ev.category == "registry_change"
    assert ev.details["event_type"] == "DeleteValue"
    assert "value_data" not in ev.details


def test_event13_value_data_over_1000_chars_is_truncated_and_flagged() -> None:
    long_value = "A" * 1500
    body = "\n".join(
        [
            _data("EventType", "SetValue"),
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("TargetObject", r"HKU\S-1-5-21-111\Software\Run\LongValue"),
            _data("Details", long_value),
        ]
    )
    ev = parse_sysmon_xml(_wrap(13, 1302, body))
    assert ev is not None
    assert len(ev.details["value_data"]) == 1000
    assert ev.details["value_data_truncated"] == "true"


def test_event13_rule_name_dash_is_omitted() -> None:
    body = "\n".join(
        [
            _data("RuleName", "-"),
            _data("EventType", "SetValue"),
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("TargetObject", r"HKU\S-1-5-21-111\Software\Run\Value"),
            _data("Details", "abc"),
        ]
    )
    ev = parse_sysmon_xml(_wrap(13, 1303, body))
    assert ev is not None
    assert "rule_name" not in ev.details


def test_registry_events_missing_target_object_raises() -> None:
    body = "\n".join(
        [
            _data("EventType", "SetValue"),
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("Details", "x"),
        ]
    )
    with pytest.raises(ValueError, match="TargetObject"):
        parse_sysmon_xml(_wrap(13, 1304, body))


def test_event255_sensor_health_mapping() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("ID", "255-77"),
            _data("Description", "Sysmon dropped an event due to queue pressure"),
        ]
    )
    ev = parse_sysmon_xml(_wrap(255, 2551, body))
    assert ev is not None
    assert ev.category == "sensor_health"
    assert ev.process_guid is None
    assert ev.pid is None
    assert ev.image is None
    assert ev.user is None
    assert ev.details["sysmon_error_id"] == "255-77"
    assert ev.details["description"] == "Sysmon dropped an event due to queue pressure"


def test_unsupported_event_id_returns_none() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("ProcessGuid", "{p}"),
        ]
    )
    assert parse_sysmon_xml(_wrap(99, 1, body)) is None


def test_event8_remote_thread_mapping() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("SourceProcessGuid", "{source}"),
            _data("SourceProcessId", "4242"),
            _data("SourceImage", r"C:\Tools\source.exe"),
            _data("SourceUser", r"CORP\alice"),
            _data("TargetProcessGuid", "{target}"),
            _data("TargetProcessId", "5252"),
            _data("TargetImage", r"C:\Windows\System32\target.exe"),
            _data("NewThreadId", "6262"),
            _data("StartAddress", "0x1234"),
            _data("StartModule", "target.dll"),
        ]
    )
    ev = parse_sysmon_xml(_wrap(8, 8001, body))
    assert ev is not None
    assert ev.category == "remote_thread"
    assert ev.source_event_id == 8
    assert ev.process_guid == "{source}"
    assert ev.pid == 4242
    assert ev.image == r"C:\Tools\source.exe"
    assert ev.user == r"CORP\alice"
    assert ev.details["TargetProcessGuid"] == "{target}"
    assert ev.details["TargetProcessId"] == "5252"
    assert ev.details["TargetImage"] == r"C:\Windows\System32\target.exe"
    assert ev.details["NewThreadId"] == "6262"
    assert ev.details["StartAddress"] == "0x1234"
    assert ev.details["StartModule"] == "target.dll"


def test_event2_file_time_change_and_event14_registry_rename() -> None:
    file_time = _wrap(
        2,
        2002,
        "\n".join(
            [
                _data("UtcTime", "2026-10-22 20:42:04.921"),
                _data("ProcessGuid", "{p}"),
                _data("ProcessId", "4242"),
                _data("Image", r"C:\Tools\tool.exe"),
                _data("TargetFilename", r"C:\Temp\sample.exe"),
                _data("CreationUtcTime", "2026-10-22 20:40:00.000"),
                _data("PreviousCreationUtcTime", "2026-10-20 10:00:00.000"),
            ]
        ),
    )
    rename = _wrap(
        14,
        2014,
        "\n".join(
            [
                _data("UtcTime", "2026-10-22 20:42:04.921"),
                _data("ProcessGuid", "{p}"),
                _data("ProcessId", "4242"),
                _data("Image", r"C:\Tools\tool.exe"),
                _data("EventType", "RenameKey"),
                _data("TargetObject", r"HKLM\Software\Old"),
                _data("NewName", r"HKLM\Software\New"),
            ]
        ),
    )
    time_event = parse_sysmon_xml(file_time)
    rename_event = parse_sysmon_xml(rename)
    assert time_event is not None and time_event.category == "file_time_change"
    assert time_event.details["TargetFilename"] == r"C:\Temp\sample.exe"
    assert time_event.details["CreationUtcTime"] == "2026-10-22 20:40:00.000"
    assert rename_event is not None and rename_event.category == "registry_rename"
    assert rename_event.details["target_object"] == r"HKLM\Software\Old"
    assert rename_event.details["new_name"] == r"HKLM\Software\New"
    assert rename_event.details["event_type"] == "rename"


def test_process_terminate_mapping_and_missing_guid() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("RuleName", "-"),
            _data("ProcessGuid", "{terminated}"),
            _data("ProcessId", "4242"),
            _data("Image", r"C:\Tools\sample.exe"),
            _data("User", r"DOMAIN\user"),
        ]
    )
    event = parse_sysmon_xml(_wrap(5, 5001, body))
    assert event is not None
    assert event.category == "process_terminate"
    assert event.process_guid == "{terminated}"
    assert event.pid == 4242
    assert event.image == r"C:\Tools\sample.exe"
    assert event.user == r"DOMAIN\user"
    assert event.command_line is None
    assert event.parent_guid is None
    assert event.parent_image is None
    assert "rule_name" not in event.details

    missing_guid = body.replace(_data("ProcessGuid", "{terminated}") + "\n", "")
    with pytest.raises(ValueError, match="ProcessGuid"):
        parse_sysmon_xml(_wrap(5, 5002, missing_guid))


def test_sensor_state_mapping_and_unknown_state() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("State", "Started"),
            _data("Version", "15.22"),
            _data("SchemaVersion", "4.91"),
        ]
    )
    xml = _wrap(4, 5003, body).replace(
        "</System>", '<Execution ProcessID="321" ThreadID="654" /></System>'
    )
    event = parse_sysmon_xml(xml)
    assert event is not None
    assert event.category == "sensor_state"
    assert event.details["state"] == "Started"
    assert event.details["sysmon_version"] == "15.22"
    assert event.details["schema_version"] == "4.91"
    assert event.details["service_process_id"] == "321"
    assert event.process_guid is None
    assert event.pid is None
    assert event.image is None
    assert event.user is None
    assert event.command_line is None
    assert event.parent_guid is None
    assert event.parent_image is None

    unknown_state = body.replace("Started", "Paused by future version")
    unknown_event = parse_sysmon_xml(
        _wrap(4, 5004, unknown_state).replace(
            "</System>", '<Execution ProcessID="321" /></System>'
        )
    )
    assert unknown_event is not None
    assert unknown_event.details["state"] == "Paused by future version"

    long_state = body.replace("Started", "x" * 60)
    long_event = parse_sysmon_xml(_wrap(4, 5005, long_state))
    assert long_event is not None
    assert long_event.details["state"] == ("x" * 47) + "..."
    assert len(long_event.details["state"]) == 50


@pytest.mark.parametrize(
    ("event_id", "event_data"),
    [
        (
            5,
            [
                _data("RuleName", "-"),
                _data("ProcessGuid", "{terminated}"),
                _data("ProcessId", "4242"),
                _data("Image", "sample.exe"),
            ],
        ),
        (
            4,
            [
                _data("State", "Started"),
                _data("Version", "15.22"),
                _data("SchemaVersion", "4.91"),
            ],
        ),
    ],
)
def test_new_event_types_honour_large_timestamp_skew(
    event_id: int, event_data: list[str]
) -> None:
    body = "\n".join([_data("UtcTime", "2026-10-23 17:23:05.058"), *event_data])
    if event_id == 4:
        body += "\n"
    event = parse_sysmon_xml(
        _wrap(event_id, 5006, body, system_time="2026-10-25T21:51:34.3470000Z")
    )
    assert event is not None
    assert event.timestamp.isoformat(timespec="milliseconds") == "2026-10-25T21:51:34.347+00:00"
    assert event.details["logged_at_utc"] == "2026-10-25T21:51:34.347Z"
    assert event.details["sysmon_utc_time"] == "2026-10-23T17:23:05.058Z"
    assert event.details["timestamp_source"] == "log_time"


def test_malformed_xml_and_missing_utctime_raise() -> None:
    with pytest.raises(ValueError, match="malformed"):
        parse_sysmon_xml("<Event><broken")
    body = _data("ProcessGuid", "{p}")
    with pytest.raises(ValueError, match="UtcTime"):
        parse_sysmon_xml(_wrap(1, 1, body))


def test_event_id_is_deterministic_and_distinguishes_reused_record_id() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("ProcessGuid", "{p}"),
        ]
    )
    xml = _wrap(1, 555, body, "2026-10-25T21:52:15.9370530Z")
    a = parse_sysmon_xml(xml)
    b = parse_sysmon_xml(xml)
    c = parse_sysmon_xml(_wrap(1, 555, body, "2026-10-25T21:52:16.9370530Z"))
    assert a is not None and b is not None
    assert c is not None
    assert a.event_id == b.event_id == "sysmon:HOST1:555:20261025T2152159370530Z"
    assert c.event_id != a.event_id


def test_timestamp_utc_aware_with_milliseconds() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("ProcessGuid", "{p}"),
        ]
    )
    ev = parse_sysmon_xml(_wrap(1, 1, body))
    assert ev is not None
    assert ev.timestamp.tzinfo == timezone.utc
    assert ev.timestamp.microsecond == 921000


def test_large_utctime_skew_uses_logged_at_and_keeps_original_utc_time() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-23 17:23:05.058"),
            _data("ProcessGuid", "{p}"),
            _data("ProcessId", "99"),
            _data("Image", "proc.exe"),
            _data("QueryName", "bad.example"),
        ]
    )
    ev = parse_sysmon_xml(
        _wrap(
            22,
            3001,
            body,
            system_time="2026-10-25T21:51:34.3470000Z",
        )
    )
    assert ev is not None
    assert ev.timestamp.isoformat(timespec="milliseconds") == "2026-10-25T21:51:34.347+00:00"
    assert ev.details["logged_at_utc"] == "2026-10-25T21:51:34.347Z"
    assert ev.details["sysmon_utc_time"] == "2026-10-23T17:23:05.058Z"
    assert abs(int(ev.details["clock_skew_seconds"]) - 192000) < 5000
    assert ev.details["timestamp_source"] == "log_time"


def test_small_utctime_skew_keeps_sysmon_utc_time() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("ProcessGuid", "{p}"),
            _data("ProcessId", "99"),
            _data("Image", "proc.exe"),
            _data("DestinationIp", "10.0.0.5"),
        ]
    )
    ev = parse_sysmon_xml(
        _wrap(
            3,
            3002,
            body,
            system_time="2026-10-22T21:00:02.0000000Z",
        )
    )
    assert ev is not None
    assert ev.timestamp.isoformat(timespec="milliseconds") == "2026-10-22T21:00:00.000+00:00"
    assert ev.details["logged_at_utc"] == "2026-10-22T21:00:02.000Z"
    assert ev.details["timestamp_source"] == "sysmon_utc_time"
    assert "clock_skew_seconds" not in ev.details
    assert "sysmon_utc_time" not in ev.details


def test_missing_system_time_raises() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 21:00:00.000"),
            _data("ProcessGuid", "{p}"),
        ]
    )
    xml = _wrap(1, 3003, body).replace(
        '    <TimeCreated SystemTime="2026-10-22T20:42:04.9210000Z" />\n',
        "",
    )
    with pytest.raises(ValueError, match="SystemTime"):
        parse_sysmon_xml(xml)


def test_command_line_preserves_non_ascii() -> None:
    body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("ProcessGuid", "{p}"),
            _data("CommandLine", "echo café ñ"),
        ]
    )
    ev = parse_sysmon_xml(_wrap(1, 1, body))
    assert ev is not None
    assert ev.command_line == "echo café ñ"


def test_read_sysmon_events_read_result_and_subprocess_encoding() -> None:
    ok_body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("ProcessGuid", "{p}"),
        ]
    )
    good = _wrap(1, 1, ok_body)
    remote_thread_body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("SourceProcessGuid", "{source}"),
            _data("SourceProcessId", "4242"),
            _data("SourceImage", r"C:\Tools\source.exe"),
            _data("TargetImage", r"C:\Tools\target.exe"),
        ]
    )
    remote_thread = _wrap(8, 2, remote_thread_body)
    unsupported = _wrap(99, 3, _data("UtcTime", "2026-10-22 20:42:04.921"))
    stdout = good + remote_thread + unsupported + "<Event><broken"
    with patch("ichnos.collectors.sysmon.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout=stdout, stderr="")
        result = read_sysmon_events(3, encoding="utf-8")
    assert len(result.events) == 2
    assert result.events[0].event_id == "sysmon:HOST1:1:20261022T2042049210000Z"
    assert result.events[1].event_id == "sysmon:HOST1:2:20261022T2042049210000Z"
    assert result.events[1].category == "remote_thread"
    assert result.events[1].details["TargetImage"] == r"C:\Tools\target.exe"
    assert result.unsupported == 1
    assert len(result.malformed) == 1
    assert "malformed" in result.malformed[0].lower()
    run.assert_called_once()
    assert run.call_args.kwargs["encoding"] == "utf-8"
    assert run.call_args.kwargs["errors"] == "replace"
    assert run.call_args.kwargs["timeout"] == 30


def test_sysmon_reader_uses_forward_record_bookmark_and_reports_truncation() -> None:
    xml = _wrap(1, 42, _data("UtcTime", "2026-10-22 20:42:04.921"))
    with patch(
        "ichnos.collectors.sysmon.subprocess.run",
        return_value=MagicMock(returncode=0, stdout=xml, stderr=""),
    ) as run:
        result = read_sysmon_events(1, after_record_id=41)

    args = run.call_args.args[0]
    assert "/q:*[System[EventRecordID > 41]]" in args
    assert "/rd:false" in args
    assert result.metadata["bookmarks"] == {
        "Microsoft-Windows-Sysmon/Operational": 42,
    }
    assert result.metadata["limit_reached"] is True
    assert result.metadata["read_through"] == "2026-10-22T20:42:04.921000+00:00"


def test_unknown_process_image_normalized_to_none() -> None:
    net_body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:04.921"),
            _data("ProcessGuid", "{00000000-0000-0000-0000-000000000000}"),
            _data("Image", "&lt;unknown process&gt;"),
            _data("DestinationIp", "10.0.0.5"),
            _data("DestinationPort", "443"),
        ]
    )
    net_event = parse_sysmon_xml(_wrap(3, 10, net_body))
    assert net_event is not None
    assert net_event.image is None

    proc_body = "\n".join(
        [
            _data("UtcTime", "2026-10-22 20:42:05.921"),
            _data("ProcessGuid", "{proc-1}"),
            _data("Image", r"C:\Tools\app.exe"),
            _data("ParentImage", " &lt;Unknown Process&gt; "),
        ]
    )
    proc_event = parse_sysmon_xml(_wrap(1, 11, proc_body))
    assert proc_event is not None
    assert proc_event.image == r"C:\Tools\app.exe"
    assert proc_event.parent_image is None
