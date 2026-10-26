from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ichnos.playbooks.detection import render_report, run_detection_playbook
from ichnos.query import Query
from ichnos.schema.event import Event
from ichnos.store import SQLiteStore


def _ts(offset: int = 0) -> datetime:
    return datetime(2026, 10, 25, 21, 52, 0, tzinfo=timezone.utc) + timedelta(seconds=offset)


def _event(
    event_id: str,
    *,
    category: str,
    source: str,
    source_event_id: int,
    timestamp: datetime,
    details: dict | None = None,
    process_guid: str | None = None,
    parent_guid: str | None = None,
    parent_image: str | None = None,
    pid: int | None = None,
    image: str | None = None,
    command_line: str | None = None,
    raw: str = "<Event>raw</Event>",
) -> Event:
    return Event(
        event_id=event_id,
        timestamp=timestamp,
        host="HOST1",
        source=source,
        source_event_id=source_event_id,
        category=category,
        details=details or {},
        process_guid=process_guid,
        parent_guid=parent_guid,
        parent_image=parent_image,
        pid=pid,
        image=image,
        command_line=command_line,
        raw=raw,
    )


def test_playbook_full_chain_in_time_order_and_event_ids() -> None:
    process = _event(
        "sys-pc",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{proc}",
        parent_guid="{parent}",
        parent_image=r"C:\Windows\explorer.exe",
        pid=200,
        image=r"C:\Tools\tool.exe",
    )
    detection = _event(
        "def-1116",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(2),
        pid=200,
        details={
            "detection_id": "det-1",
            "threat_id": "17463",
            "threat_name": "Tool:Win32/EICAR_Test_File",
            "file_path": r"C:\Users\u\Downloads\sample.exe",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    action = _event(
        "def-1117",
        category="defender_action",
        source="defender",
        source_event_id=1117,
        timestamp=_ts(3),
        pid=200,
        details={
            "detection_id": "det-1",
            "threat_id": "17463",
            "threat_name": "Tool:Win32/EICAR_Test_File",
            "action": "Quarantine",
            "file_path": r"C:\Users\u\Downloads\sample.exe",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    net = _event(
        "sys-net",
        category="network_connect",
        source="sysmon",
        source_event_id=3,
        timestamp=_ts(4),
        process_guid="{proc}",
        details={"DestinationHostname": "secure.example.org", "DestinationPort": "443"},
    )
    cfg = _event(
        "def-5007",
        category="defender_config_change",
        source="defender",
        source_event_id=5007,
        timestamp=_ts(5),
        details={
            "new_value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction\17463 = 0x6",
            "setting": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction\17463",
            "setting_value": "0x6",
        },
    )
    stream = _event(
        "sys-stream",
        category="file_stream",
        source="sysmon",
        source_event_id=15,
        timestamp=_ts(10),
        process_guid="{proc}",
        details={"target_file": r"C:\Users\u\Downloads\sample.exe"},
    )
    parent = _event(
        "sys-parent",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(-5),
        process_guid="{parent}",
        image=r"C:\Windows\explorer.exe",
        pid=100,
    )

    with SQLiteStore() as store:
        store.add_many([parent, process, detection, action, net, cfg, stream])
        report = run_detection_playbook(Query(store), detection)

    assert [e.event_id for e in report.entries] == [
        "sys-pc",
        "def-1116",
        "def-1117",
        "sys-net",
        "def-5007",
        "sys-stream",
    ]
    assert tuple(sorted(e.timestamp for e in report.entries)) == tuple(e.timestamp for e in report.entries)


def test_playbook_lineage_root_first_and_missing_parent_caveat() -> None:
    process = _event(
        "sys-child",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{child}",
        parent_guid="{missing}",
        pid=7,
        image=r"C:\Temp\child.exe",
    )
    detection = _event(
        "def-a",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(2),
        pid=7,
        details={
            "detection_id": "det-a",
            "threat_id": "1",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )

    with SQLiteStore() as store:
        store.add_many([process, detection])
        report = run_detection_playbook(Query(store), detection)

    assert report.process_lineage == (r"C:\Temp\child.exe",)
    assert "Process ancestry is incomplete: the parent's creation event is not in the database." in report.caveats


def test_playbook_no_matching_process_has_caveat_and_empty_lineage() -> None:
    detection = _event(
        "def-no-proc",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(2),
        pid=999,
        details={
            "detection_id": "det-z",
            "threat_id": "2",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )

    with SQLiteStore() as store:
        store.add(detection)
        report = run_detection_playbook(Query(store), detection)

    assert report.process_lineage == ()
    assert "No Sysmon process matched this detection." in report.caveats


def test_playbook_fixed_caveats_always_present() -> None:
    detection = _event(
        "def-cav",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(1),
        pid=1,
        details={
            "detection_id": "det-cav",
            "threat_id": "2",
            "process_start_utc": "2026-10-25T21:52:01.000Z",
        },
    )

    with SQLiteStore() as store:
        store.add(detection)
        report = run_detection_playbook(Query(store), detection)

    assert (
        "Sysmon records network, file, registry and stream events only when a configuration rule matches. No event means no rule matched, not that nothing happened."
        in report.caveats
    )
    assert (
        "This report states what was recorded. It does not decide whether anything was malicious."
        in report.caveats
    )


def test_render_report_sanitizes_and_caps_attacker_controlled_text() -> None:
    long_url = "https://example.org/" + ("a" * 1000)
    process = _event(
        "sys-clean",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{pc}",
        pid=10,
        image="bad\nimage.exe",
        command_line=f"cmd /c whoami\n{long_url}",
        raw="<Event>SECRET_RAW_XML</Event>",
    )
    detection = _event(
        "def-clean",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(1),
        pid=10,
        details={
            "detection_id": "det-clean",
            "threat_id": "7",
            "threat_name": "SafeName",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )

    with SQLiteStore() as store:
        store.add_many([process, detection])
        report = run_detection_playbook(Query(store), detection)

    text = render_report(report)
    assert "overrode" not in text.lower()
    assert "SECRET_RAW_XML" not in text
    for line in text.splitlines():
        assert "\n" not in line
        assert len(line) <= 600
    assert "..." in text


def test_run_detection_playbook_non_defender_event_raises() -> None:
    non_defender = _event(
        "sys-only",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
    )
    with SQLiteStore() as store:
        with pytest.raises(ValueError):
            run_detection_playbook(Query(store), non_defender)
