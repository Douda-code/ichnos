from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ichnos.playbooks.detection import render_report, run_detection_playbook, run_detection_playbooks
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
    file_hash: str | None = None,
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
        file_hash=file_hash,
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
    assert report.caveats.count("No Sysmon process matched this detection.") == 1


def test_run_detection_playbooks_groups_siblings_and_uses_process_bearing_sibling() -> None:
    first = _event(
        "def-group-first", category="defender_detection", source="defender", source_event_id=1116,
        timestamp=_ts(0), details={"detection_id": "group-one", "file_path": r"C:\Downloads\eicar.com"},
    )
    second = _event(
        "def-group-second", category="defender_detection", source="defender", source_event_id=1116,
        timestamp=_ts(1), pid=321,
        details={"detection_id": "group-one", "source_url": "https://example.test/eicar.com",
                 "process_start_utc": "2026-10-25T21:52:00.000Z"},
    )
    process = _event(
        "sys-group-process", category="process_create", source="sysmon", source_event_id=1,
        timestamp=_ts(0), process_guid="{group}", pid=321, image=r"C:\Browser\browser.exe",
    )
    with SQLiteStore() as store:
        store.add_many([first, second, process])
        reports = run_detection_playbooks(Query(store), _ts(-1), _ts(5))

    assert len(reports) == 1
    assert reports[0].title == "Detection report: group-one"
    assert "C:\\Browser\\browser.exe" in reports[0].process_lineage
    assert {entry.event_id for entry in reports[0].entries} >= {"def-group-first", "def-group-second"}


def test_run_detection_playbooks_returns_one_report_per_detection_id() -> None:
    detections = [
        _event(
            f"def-distinct-{name}", category="defender_detection", source="defender", source_event_id=1116,
            timestamp=_ts(offset), details={"detection_id": name},
        )
        for name, offset in (("incident-a", 0), ("incident-b", 2))
    ]
    with SQLiteStore() as store:
        store.add_many(detections)
        reports = run_detection_playbooks(Query(store), _ts(-1), _ts(5))

    assert [report.title for report in reports] == [
        "Detection report: incident-a",
        "Detection report: incident-b",
    ]


def test_run_detection_playbooks_keeps_events_without_detection_id_separate() -> None:
    detections = [
        _event(f"def-no-id-{i}", category="defender_detection", source="defender", source_event_id=1116,
               timestamp=_ts(i), details={})
        for i in range(2)
    ]
    with SQLiteStore() as store:
        store.add_many(detections)
        reports = run_detection_playbooks(Query(store), _ts(-1), _ts(5))

    assert len(reports) == 2
    assert [entry.event_id for report in reports for entry in report.entries] == ["def-no-id-0", "def-no-id-1"]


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


def test_playbook_wording_by_defender_category() -> None:
    detection = _event(
        "def-word-1116",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(1),
        pid=1,
        details={
            "detection_id": "det-word",
            "threat_id": "2",
            "threat_name": "Tool:Win32/EICAR_Test_File",
            "severity": "Severe",
            "process_start_utc": "2026-10-25T21:52:01.000Z",
        },
    )
    action = _event(
        "def-word-1117",
        category="defender_action",
        source="defender",
        source_event_id=1117,
        timestamp=_ts(2),
        pid=1,
        details={
            "detection_id": "det-word",
            "threat_id": "2",
            "threat_name": "Tool:Win32/EICAR_Test_File",
            "action": "Not Applicable",
            "process_start_utc": "2026-10-25T21:52:01.000Z",
        },
    )

    with SQLiteStore() as store:
        store.add_many([detection, action])
        report = run_detection_playbook(Query(store), detection)

    summary_by_id = {entry.event_id: entry.summary for entry in report.entries}
    assert (
        summary_by_id["def-word-1116"]
        == "Defender detected Tool:Win32/EICAR_Test_File (severity: Severe)"
    )
    assert summary_by_id["def-word-1117"] == "Defender took action on Tool:Win32/EICAR_Test_File"
    assert "Not Applicable" not in summary_by_id["def-word-1117"]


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
            "severity": "Low",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )

    with SQLiteStore() as store:
        store.add_many([process, detection])
        report = run_detection_playbook(Query(store), detection)

    text = render_report(report)
    assert "overrode" not in text.lower()
    assert "SECRET_RAW_XML" not in text
    process_line = next(line for line in text.splitlines() if "(sys-clean)" in line)
    assert process_line.endswith("(sys-clean)")
    assert ")  (sys-clean)" in process_line
    for line in text.splitlines():
        assert "\n" not in line
        assert len(line) <= 600
    assert "..." in text


def test_download_evidence_dns_entry_present_and_labeled() -> None:
    detection = _event(
        "def-dns",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(0),
        pid=123,
        details={
            "detection_id": "det-dns",
            "threat_id": "3",
            "threat_name": "ExampleThreat",
            "severity": "High",
            "source_url": "https://secure.example.org/a.zip",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    dns = _event(
        "sys-dns",
        category="dns_query",
        source="sysmon",
        source_event_id=22,
        timestamp=_ts(-20),
        details={"QueryName": "secure.example.org"},
    )

    with SQLiteStore() as store:
        store.add_many([detection, dns])
        report = run_detection_playbook(Query(store), detection)

    dns_entry = next(entry for entry in report.entries if entry.event_id == "sys-dns")
    assert dns_entry.summary.endswith("(matched by host name and time, not by process)")


def test_download_evidence_none_found_adds_caveat() -> None:
    detection = _event(
        "def-no-dns",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(0),
        pid=123,
        details={
            "detection_id": "det-no-dns",
            "threat_id": "3",
            "threat_name": "ExampleThreat",
            "severity": "High",
            "source_url": "https://secure.example.org/a.zip",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )

    with SQLiteStore() as store:
        store.add(detection)
        report = run_detection_playbook(Query(store), detection)

    assert (
        "No network event could be associated with the detected activity in the window (Sysmon only logs connections its configuration matches; records without a reliable identity or unique path are left unassociated)."
        in report.caveats
    )


def test_download_network_activity_groups_program_matches_and_ignores_outside_events() -> None:
    process = _event(
        "sys-browser",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{browser}",
        parent_guid="{parent}",
        parent_image=r"C:\Program Files\Browser\BrowserShell.EXE",
        pid=123,
        image=r"C:\Program Files\Browser\browser.exe",
    )
    detection = _event(
        "def-browser",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(0),
        pid=123,
        details={
            "detection_id": "det-browser",
            "source_url": "https://download.example/file.exe",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    events = [
        _event("net-a", category="network_connect", source="sysmon", source_event_id=3,
               timestamp=_ts(-10), image=r"C:\Other\BROWSER.EXE",
               details={"DestinationIp": "203.0.113.4", "DestinationPort": "443"}),
        _event("net-b", category="network_connect", source="sysmon", source_event_id=3,
               timestamp=_ts(5), image=r"C:\Other\browser.exe",
               details={"DestinationIp": "203.0.113.4", "DestinationPort": "443"}),
        _event("net-parent", category="network_connect", source="sysmon", source_event_id=3,
               timestamp=_ts(8), image=r"C:\Program Files\Browser\browsershell.exe",
               details={"DestinationIp": "203.0.113.5", "DestinationPort": "8443"}),
        _event("net-before", category="network_connect", source="sysmon", source_event_id=3,
               timestamp=_ts(-121), image="browser.exe",
               details={"DestinationIp": "203.0.113.6", "DestinationPort": "443"}),
        _event("net-after", category="network_connect", source="sysmon", source_event_id=3,
               timestamp=_ts(31), image="browser.exe",
               details={"DestinationIp": "203.0.113.7", "DestinationPort": "443"}),
        _event("net-other", category="network_connect", source="sysmon", source_event_id=3,
               timestamp=_ts(1), image="unrelated.exe",
               details={"DestinationIp": "203.0.113.8", "DestinationPort": "443"}),
    ]
    with SQLiteStore() as store:
        store.add_many([process, detection, *events])
        report = run_detection_playbook(Query(store), detection)

    network_entries = [entry for entry in report.entries if entry.kind == "network_activity"]
    assert [(entry.event_id, entry.timestamp) for entry in network_entries] == [
        ("net-a", _ts(-10)),
        ("net-parent", _ts(8)),
    ]
    assert network_entries[0].summary == (
        "Network: BROWSER.EXE connected to 203.0.113.4:443 "
        "(2 times, 21:51:50 to 21:52:05) "
        "(matched by program name and time, not by process instance)"
    )
    assert "Connections are listed by destination address. Sysmon does not record which name was looked up, and a browser may resolve names itself, so the download host cannot be confirmed from these." in report.caveats
    excluded = {"net-before", "net-after", "net-other", "net-b"}
    assert not excluded.intersection(entry.event_id for entry in network_entries)


def test_download_network_activity_keeps_same_basename_paths_separate() -> None:
    parent = _event(
        "sys-parent-browser",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(-1),
        process_guid="{parent-browser}",
        pid=122,
        image=r"C:\Apps\B\browser.exe",
    )
    process = _event(
        "sys-child-browser",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{child-browser}",
        parent_guid="{parent-browser}",
        parent_image=r"C:\Apps\B\browser.exe",
        pid=123,
        image=r"C:\Apps\A\browser.exe",
    )
    detection = _event(
        "def-collision",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(1),
        pid=123,
        details={
            "detection_id": "det-collision",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    network_a = _event(
        "net-path-a",
        category="network_connect",
        source="sysmon",
        source_event_id=3,
        timestamp=_ts(2),
        image=r"C:\Apps\A\browser.exe",
        details={"DestinationIp": "203.0.113.10", "DestinationPort": "443"},
    )
    network_b = _event(
        "net-path-b",
        category="network_connect",
        source="sysmon",
        source_event_id=3,
        timestamp=_ts(3),
        image=r"C:\Apps\B\browser.exe",
        details={"DestinationIp": "203.0.113.10", "DestinationPort": "443"},
    )
    with SQLiteStore() as store:
        store.add_many([parent, process, detection, network_a, network_b])
        report = run_detection_playbook(Query(store), detection)

    network_entries = [entry for entry in report.entries if entry.kind == "network_activity"]
    assert {entry.event_id for entry in network_entries} == {"net-path-a", "net-path-b"}
    assert all("matched by full image path" in entry.summary for entry in network_entries)


def test_download_network_activity_does_not_join_ambiguous_basenames() -> None:
    parent = _event(
        "sys-parent-ambiguous",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(-1),
        process_guid="{parent-ambiguous}",
        pid=122,
        image=r"C:\Apps\B\browser.exe",
    )
    process = _event(
        "sys-child-ambiguous",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{child-ambiguous}",
        parent_guid="{parent-ambiguous}",
        parent_image=r"C:\Apps\B\browser.exe",
        pid=123,
        image=r"C:\Apps\A\browser.exe",
    )
    detection = _event(
        "def-ambiguous",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(1),
        pid=123,
        details={
            "detection_id": "det-ambiguous",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    ambiguous = _event(
        "net-ambiguous",
        category="network_connect",
        source="sysmon",
        source_event_id=3,
        timestamp=_ts(2),
        image="browser.exe",
        details={"DestinationIp": "203.0.113.11", "DestinationPort": "443"},
    )
    with SQLiteStore() as store:
        store.add_many([parent, process, detection, ambiguous])
        report = run_detection_playbook(Query(store), detection)

    assert not any(entry.kind == "network_activity" for entry in report.entries)
    assert any("left unassociated" in caveat for caveat in report.caveats)


def test_download_network_activity_rejects_known_unrelated_process_instance() -> None:
    process = _event(
        "sys-known-browser",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{known-browser}",
        pid=123,
        image=r"C:\Apps\A\browser.exe",
    )
    detection = _event(
        "def-negative",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(1),
        pid=123,
        details={
            "detection_id": "det-negative",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    unrelated = _event(
        "net-unrelated-process",
        category="network_connect",
        source="sysmon",
        source_event_id=3,
        timestamp=_ts(2),
        process_guid="{different-instance}",
        image=r"C:\Apps\A\browser.exe",
        details={"DestinationIp": "203.0.113.12", "DestinationPort": "443"},
    )
    with SQLiteStore() as store:
        store.add_many([process, detection, unrelated])
        report = run_detection_playbook(Query(store), detection)

    assert not any(entry.kind == "network_activity" for entry in report.entries)
    assert any("left unassociated" in caveat for caveat in report.caveats)


def test_download_network_activity_is_capped_at_15_groups() -> None:
    process = _event(
        "sys-cap-process", category="process_create", source="sysmon", source_event_id=1,
        timestamp=_ts(0), process_guid="{cap}", pid=777, image=r"C:\Browser\browser.exe",
    )
    detection = _event(
        "def-cap", category="defender_detection", source="defender", source_event_id=1116,
        timestamp=_ts(0), pid=777,
        details={"detection_id": "det-cap", "source_url": "https://download.example/file", "process_start_utc": "2026-10-25T21:52:00.000Z"},
    )
    nets = [
        _event(f"net-cap-{i}", category="network_connect", source="sysmon", source_event_id=3,
               timestamp=_ts(i), image="browser.exe",
               details={"DestinationIp": f"198.51.100.{i}", "DestinationPort": "443"})
        for i in range(16)
    ]
    frequent = _event(
        "net-cap-frequent", category="network_connect", source="sysmon", source_event_id=3,
        timestamp=_ts(20), image="browser.exe",
        details={"DestinationIp": "198.51.100.1", "DestinationPort": "443"},
    )
    with SQLiteStore() as store:
        store.add_many([process, detection, *nets, frequent])
        report = run_detection_playbook(Query(store), detection)

    network_entries = [entry for entry in report.entries if entry.kind == "network_activity"]
    assert len(network_entries) == 15
    assert "net-cap-1" in {entry.event_id for entry in network_entries}
    assert "net-cap-15" not in {entry.event_id for entry in network_entries}


def test_download_network_activity_uses_matching_file_hash_when_path_is_missing() -> None:
    sample_hash = "a" * 64
    process = _event(
        "sys-hashed-process",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{hashed-process}",
        pid=123,
        image=r"C:\Apps\sample.exe",
        file_hash=sample_hash,
    )
    detection = _event(
        "def-hashed-process",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(1),
        pid=123,
        details={
            "detection_id": "det-hashed-process",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    network = _event(
        "net-hash-only",
        category="network_connect",
        source="sysmon",
        source_event_id=3,
        timestamp=_ts(2),
        file_hash=sample_hash,
        details={"DestinationIp": "203.0.113.13", "DestinationPort": "443"},
    )
    with SQLiteStore() as store:
        store.add_many([process, detection, network])
        report = run_detection_playbook(Query(store), detection)

    network_entry = next(entry for entry in report.entries if entry.kind == "network_activity")
    assert network_entry.event_id == "net-hash-only"
    assert "matched by file hash" in network_entry.summary


def test_download_evidence_ignores_unrelated_host() -> None:
    detection = _event(
        "def-host",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(0),
        pid=55,
        details={
            "detection_id": "det-host",
            "threat_id": "9",
            "threat_name": "AnotherThreat",
            "severity": "Medium",
            "source_url": "https://secure.example.org/a.zip",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    unrelated_dns = _event(
        "sys-dns-other",
        category="dns_query",
        source="sysmon",
        source_event_id=22,
        timestamp=_ts(-15),
        details={"QueryName": "other.example.org"},
    )

    with SQLiteStore() as store:
        store.add_many([detection, unrelated_dns])
        report = run_detection_playbook(Query(store), detection)

    assert all(entry.event_id != "sys-dns-other" for entry in report.entries)


def test_report_sections_and_summaries_exclude_interpretive_words_and_raw_xml() -> None:
    parent = _event(
        "sys-parent-safe",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(-10),
        process_guid="{safe-parent}",
        image=r"C:\Windows\explorer.exe",
        pid=50,
        raw="<Event>parent</Event>",
    )
    process = _event(
        "sys-proc-safe",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{safe-proc}",
        parent_guid="{safe-parent}",
        parent_image=r"C:\Windows\explorer.exe",
        pid=200,
        image=r"C:\Tools\tool.exe",
        command_line="cmd /c echo test",
        raw="<Event>process</Event>",
    )
    detection = _event(
        "def-safe-1116",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(2),
        pid=200,
        details={
            "detection_id": "det-safe-1",
            "threat_id": "17463",
            "threat_name": "Tool:Win32/EICAR_Test_File",
            "severity": "Severe",
            "file_path": r"C:\Users\u\Downloads\sample.exe",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
        raw="<Event>detection</Event>",
    )
    action = _event(
        "def-safe-1117",
        category="defender_action",
        source="defender",
        source_event_id=1117,
        timestamp=_ts(3),
        pid=200,
        details={
            "detection_id": "det-safe-1",
            "threat_id": "17463",
            "threat_name": "Tool:Win32/EICAR_Test_File",
            "action": "Quarantine",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
        raw="<Event>action</Event>",
    )
    cfg = _event(
        "def-safe-5007",
        category="defender_config_change",
        source="defender",
        source_event_id=5007,
        timestamp=_ts(5),
        details={
            "new_value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction\17463 = 0x6",
            "setting": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction\17463",
            "setting_value": "0x6",
        },
        raw="<Event>config</Event>",
    )

    with SQLiteStore() as store:
        store.add_many([parent, process, detection, action, cfg])
        report = run_detection_playbook(Query(store), detection)

    assert report.process_lineage == (r"C:\Windows\explorer.exe", r"C:\Tools\tool.exe")
    summary_blob = "\n".join(entry.summary for entry in report.entries)
    lineage_blob = "\n".join(report.process_lineage)

    rendered = render_report(report)
    lines = rendered.splitlines()
    lineage_start = lines.index("Process lineage") + 1
    timeline_start = lines.index("Timeline") + 1
    caveats_start = lines.index("Limits and caveats")
    rendered_lineage = "\n".join(lines[lineage_start : timeline_start - 1])
    rendered_timeline = "\n".join(lines[timeline_start:caveats_start])

    banned_words = ["malicious", "attack", "overrode", "overrid", "allowed", "virus", "infected"]
    for word in banned_words:
        assert word not in summary_blob.lower()
        assert word not in lineage_blob.lower()
        assert word not in rendered_lineage.lower()
        assert word not in rendered_timeline.lower()

    assert "<event" not in rendered.lower()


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


def test_unknown_process_image_is_treated_as_missing_in_playbook() -> None:
    from ichnos.playbooks.detection import _entry_from_event

    proc = _event(
        "sys-pc",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{proc}",
        parent_guid="{parent}",
        parent_image="<unknown process>",
        pid=200,
        image="<unknown process>",
    )
    detection = _event(
        "def-1116",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(2),
        pid=200,
        details={
            "detection_id": "det-unknown",
            "threat_name": "Test:Win32/Sample",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    net_unknown = _event(
        "sys-net-unk",
        category="network_connect",
        source="sysmon",
        source_event_id=3,
        timestamp=_ts(1),
        image="<unknown process>",
        details={"DestinationIp": "198.51.100.2", "DestinationPort": "443"},
    )
    with SQLiteStore() as store:
        store.add_many([proc, detection, net_unknown])
        report = run_detection_playbook(Query(store), detection)

    assert report.process_lineage == ("<unknown image>",)
    assert not any(entry.kind == "network_activity" for entry in report.entries)

    winlog_ev = _event(
        "win-1",
        category="log_cleared",
        source="windows_eventlog",
        source_event_id=1102,
        timestamp=_ts(5),
    )
    assert _entry_from_event(winlog_ev).source == "windows_eventlog"


def test_playbook_does_not_duplicate_process_attributed_network_event_and_uses_destination_ip() -> None:
    proc = _event(
        "sys-pc-net",
        category="process_create",
        source="sysmon",
        source_event_id=1,
        timestamp=_ts(0),
        process_guid="{browser-guid}",
        pid=200,
        image=r"C:\Browser\msedge.exe",
    )
    net = _event(
        "sys-net-ip-only",
        category="network_connect",
        source="sysmon",
        source_event_id=3,
        timestamp=_ts(1),
        process_guid="{browser-guid}",
        image=r"C:\Browser\msedge.exe",
        details={"DestinationIp": "198.51.100.42", "DestinationPort": "443"},
    )
    detection = _event(
        "def-1116-net",
        category="defender_detection",
        source="defender",
        source_event_id=1116,
        timestamp=_ts(2),
        pid=200,
        details={
            "detection_id": "det-net-dedup",
            "threat_name": "Test:Win32/Sample",
            "source_url": "https://cdn.example.test/sample.exe",
            "process_start_utc": "2026-10-25T21:52:00.000Z",
        },
    )
    with SQLiteStore() as store:
        store.add_many([proc, net, detection])
        report = run_detection_playbook(Query(store), detection)

    net_entries = [entry for entry in report.entries if entry.event_id == "sys-net-ip-only"]
    assert len(net_entries) == 1
    assert net_entries[0].summary == "Network connect recorded: 198.51.100.42:443"
    assert not any("No network event from this program" in caveat for caveat in report.caveats)
    assert any("Connections are listed by destination address" in caveat for caveat in report.caveats)
