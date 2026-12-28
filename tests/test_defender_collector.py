from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

from ichnos.collectors.defender import parse_defender_xml, read_defender_events
from ichnos.collectors.sysmon import ReadResult
from ichnos.ingest import IngestReport, ingest_defender
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.windows import system_tool_path

_NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'


def _wrap(event_id: int, record_id: int, body: str) -> str:
    return f"""<Event {_NS}>
  <System>
    <EventID>{event_id}</EventID>
    <Computer>HOST1</Computer>
    <EventRecordID>{record_id}</EventRecordID>
    <TimeCreated SystemTime="2026-10-25T21:52:15.9370530Z" />
  </System>
  <EventData>
{body}
  </EventData>
</Event>"""


def _data(name: str, value: str) -> str:
    return f'    <Data Name="{name}">{value}</Data>'


def test_read_defender_events_uses_system_tool_path() -> None:
    with patch("ichnos.collectors.defender.subprocess.run") as run:
        run.return_value = type("Process", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        read_defender_events()

    assert run.call_args.args[0][0] == system_tool_path("wevtutil")


def test_defender_event1116_parse_full_mapping() -> None:
    body = "\n".join(
        [
            _data("Detection ID", "B12345"),
            _data("Detection Time", "2026-10-25T21:52:12.503Z"),
            _data("Threat ID", "2147483649"),
            _data("Threat Name", "Backdoor:Win64/RiskTool"),
            _data("Severity Name", "Severe"),
            _data("Category Name", "Exploit"),
            _data("Source Name", "Downloads"),
            _data("Detection User", r"CORP\alice"),
            _data(
                "Path",
                "file:_C:\\Users\\U\\Downloads\\Unconfirmed 1.crdownload; "
                "webfile:_C:\\Users\\U\\Downloads\\Unconfirmed 1.crdownload|"
                "https://secure.example.org/a.zip?token=SECRET|pid:10220,ProcessStart:134374387325035001",
            ),
            _data("Origin Name", "Web"),
            _data("Type Name", "Download"),
            _data("Action Name", "Alert"),
            _data("Status Code", "0"),
            _data("State", "Detected"),
            _data("Error Code", "0"),
            _data("Error Description", ""),
            _data("Additional Actions String", ""),
            _data("Remediation User", ""),
            _data("Security intelligence Version", "1.2.3.4"),
            _data("Engine Version", "4.18.25090.4"),
        ]
    )
    ev = parse_defender_xml(_wrap(1116, 42, body))
    assert ev is not None
    assert ev.event_id == "defender:HOST1:42:20261025T2152159370530Z"
    assert ev.category == "defender_detection"
    assert ev.source == "defender"
    assert ev.source_event_id == 1116
    assert ev.host == "HOST1"
    assert ev.pid == 10220
    assert ev.user == r"CORP\alice"
    assert ev.details["detection_id"] == "B12345"
    assert ev.details["threat_name"] == "Backdoor:Win64/RiskTool"
    assert ev.details["file_path"] == r"C:\Users\U\Downloads\Unconfirmed 1.crdownload"
    assert ev.details["source_url"] == "https://secure.example.org/a.zip"
    assert ev.details["source_url_query_stripped"] == "true"
    assert ev.details["process_start_utc"] == "2026-10-25T21:52:12.503Z"
    assert ev.timestamp == datetime(2026, 10, 25, 21, 52, 15, 937053, tzinfo=timezone.utc)
    assert "SECRET" not in "\n".join(ev.details.values())
    assert "token=" not in "\n".join(ev.details.values())


def test_defender_path_fallback_does_not_call_undefined_query_helper() -> None:
    event = parse_defender_xml(
        _wrap(1116, 43, _data("Path", " ; "))
    )
    assert event is not None
    assert event.details["path"] == ";"


def test_defender_event1117_parses_action_and_remediation_user() -> None:
    body = "\n".join(
        [
            _data("Detection ID", "B67890"),
            _data("Detection Time", "2026-10-25T21:52:13.123Z"),
            _data("Threat ID", "123"),
            _data("Threat Name", "Trojan:Win32/Test"),
            _data("Severity Name", "High"),
            _data("Category Name", "Execution"),
            _data("Source Name", "Email"),
            _data("Detection User", r"CORP\svc_anti"),
            _data("Path", "file:_C:\\Temp\\bad.exe"),
            _data("Origin Name", "Email"),
            _data("Type Name", "Behavioral"),
            _data("Action Name", "Quarantine"),
            _data("Status Code", "5"),
            _data("State", "Removed"),
            _data("Remediation User", r"CORP\admin"),
            _data("Security intelligence Version", "1.2.3.5"),
            _data("Engine Version", "4.18.25090.5"),
        ]
    )
    ev = parse_defender_xml(_wrap(1117, 94, body))
    assert ev is not None
    assert ev.category == "defender_action"
    assert ev.details["action"] == "Quarantine"
    assert ev.details["remediation_user"] == r"CORP\admin"
    assert ev.details["detection_id"] == "B67890"


def test_defender_timestamp_7_digit_fraction_truncates_to_utc() -> None:
    xml = _wrap(
        1116,
        55,
        "\n".join(
            [
                _data("Detection ID", "B555"),
                _data("Detection User", r"CORP\alice"),
                _data("Path", "file:_C:\\Temp\\sample.exe"),
            ]
        ),
    )
    ev = parse_defender_xml(xml)
    assert ev is not None
    assert ev.timestamp == datetime(2026, 10, 25, 21, 52, 15, 937053, tzinfo=timezone.utc)


def test_defender_unsupported_event_returns_none() -> None:
    xml = _wrap(2010, 12, _data("Detection User", r"CORP\alice"))
    assert parse_defender_xml(xml) is None


def test_defender_path_odd_shape_does_not_raise_and_hides_secret_tokens() -> None:
    xml = _wrap(
        1116,
        88,
        "\n".join(
            [
                _data("Detection ID", "B888"),
                _data("Threat Name", "Bad"),
                _data("Detection User", r"CORP\alice"),
                _data("Path", "this is not a valid defender path?token=SECRET"),
            ]
        ),
    )
    ev = parse_defender_xml(xml)
    assert ev is not None
    assert ev.details["path"] == "this is not a valid defender path"[:500]
    assert "SECRET" not in "\n".join(ev.details.values())
    assert "token=" not in "\n".join(ev.details.values())


def test_ingest_defender_returns_report_and_uses_store() -> None:
    store = SQLiteStore()
    first = Event(
        event_id="defender:one",
        timestamp=datetime(2026, 10, 25, 12, 0, 0, tzinfo=timezone.utc),
        host="HOST1",
        source="defender",
        source_event_id=1116,
        category="defender_detection",
        user="CORP\\alice",
        raw="<Event>one</Event>",
    )
    second = Event(
        event_id="defender:two",
        timestamp=datetime(2026, 10, 25, 12, 1, 0, tzinfo=timezone.utc),
        host="HOST1",
        source="defender",
        source_event_id=1117,
        category="defender_action",
        user="CORP\\bob",
        raw="<Event>two</Event>",
    )
    result = ReadResult(
        events=[first, second],
        unsupported=2,
        malformed=["bad defender xml", "bad defender xml 2", "bad defender xml 3", "bad defender xml 4", "bad defender xml 5"],
    )

    with patch("ichnos.ingest.read_defender_events", return_value=result):
        report = ingest_defender(store, max_events=25)

    assert isinstance(report, IngestReport)
    assert report.inserted == 2
    assert report.duplicates == 0
    assert report.unsupported == 2
    assert report.malformed_count == 5
    assert report.malformed_samples == [
        "bad defender xml",
        "bad defender xml 2",
        "bad defender xml 3",
        "bad defender xml 4",
        "bad defender xml 5",
    ]
    assert store.get("defender:one") == first
    assert store.get("defender:two") == second


def test_defender_event5007_parses_config_change() -> None:
    body = "\n".join(
        [
            _data("Product Name", "Microsoft Defender Antivirus"),
            _data("Product Version", "4.18.25090.4"),
            _data(
                "Old Value",
                "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Threats\\ThreatIDDefaultAction\\17463 = 0x5",
            ),
            _data(
                "New Value",
                "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Threats\\ThreatIDDefaultAction\\17463 = 0x6",
            ),
        ]
    )
    ev = parse_defender_xml(_wrap(5007, 5001, body))
    assert ev is not None
    assert ev.category == "defender_config_change"
    assert ev.event_id == "defender:HOST1:5001:20261025T2152159370530Z"
    assert ev.source == "defender"
    assert ev.pid is None
    assert ev.user is None
    assert ev.details["old_value"] == "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Threats\\ThreatIDDefaultAction\\17463 = 0x5"
    assert ev.details["new_value"] == "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Threats\\ThreatIDDefaultAction\\17463 = 0x6"
    assert ev.details["setting"] == r"HKLM\SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction\17463"
    assert ev.details["setting_value"] == "0x6"
    assert ev.details["old_setting"] == r"HKLM\SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction\17463"
    assert ev.details["old_setting_value"] == "0x5"


def test_defender_event5007_empty_old_value_is_omitted() -> None:
    body = "\n".join(
        [
            _data("Product Name", "Microsoft Defender Antivirus"),
            _data("Old Value", ""),
            _data("New Value", "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Threats\\ThreatIDDefaultAction\\17463 = 0x6"),
        ]
    )
    ev = parse_defender_xml(_wrap(5007, 5002, body))
    assert ev is not None
    assert "old_value" not in ev.details
    assert "old_setting" not in ev.details
    assert ev.details["setting"] == r"HKLM\SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction\17463"
    assert ev.details["setting_value"] == "0x6"


def test_defender_event5007_no_equals_sign_does_not_raise() -> None:
    body = "\n".join(
        [
            _data("Product Name", "Microsoft Defender Antivirus"),
            _data("New Value", "plain text no equals sign"),
        ]
    )
    ev = parse_defender_xml(_wrap(5007, 5003, body))
    assert ev is not None
    assert ev.details["new_value"] == "plain text no equals sign"
    assert "setting" not in ev.details
    assert "setting_value" not in ev.details


def test_defender_event5007_long_value_is_cut_and_flagged() -> None:
    long_value = "X" * 1500
    raw = f"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Threats\\ThreatIDDefaultAction\\17463 = {long_value}"
    body = "\n".join(
        [
            _data("Product Name", "Microsoft Defender Antivirus"),
            _data("New Value", raw),
        ]
    )
    ev = parse_defender_xml(_wrap(5007, 5004, body))
    assert ev is not None
    assert ev.details["new_value"] == raw[:1000]
    assert ev.details["setting"] == r"HKLM\SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction\17463"
    assert ev.details["setting_value"] == raw[:1000].split(" = ", 1)[1]
    assert ev.details["value_truncated"] == "true"
