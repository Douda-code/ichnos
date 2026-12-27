from __future__ import annotations

import ast
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ichnos.cli import main
from ichnos.coverage import coverage_for_window
from ichnos.findings.baseline import BASELINE, is_routine
from ichnos.findings.engine import run_investigation
from ichnos.findings.facts import related_processes
from ichnos.findings.models import Anchor, CheckRecord, Finding, RuleResult
from ichnos.findings.render import _OUTCOME_TEXT, render_investigation
from ichnos.findings.rules import RULES
from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore

BASE = datetime(2026, 11, 4, 12, 0, tzinfo=timezone.utc)
FORBIDDEN_WORDS = re.compile(
    r"\b(?:malicious|attack|attacker|overrode|override|infected|compromised|virus|hacked|safe|clean)\b",
    re.IGNORECASE,
)


def assert_no_forbidden_words(text: str) -> None:
    assert FORBIDDEN_WORDS.search(text) is None


def _runtime_string_literals() -> list[str]:
    package = Path(__file__).parents[1] / "src" / "ichnos" / "findings"
    values: list[str] = []
    for filename in ("rules.py", "render.py"):
        tree = ast.parse((package / filename).read_text(encoding="utf-8"))
        values.extend(
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        )
    return values


def event(
    event_id: str,
    source: str,
    category: str,
    offset: int = 0,
    *,
    source_event_id: int = 1,
    image: str | None = None,
    pid: int | None = None,
    process_guid: str | None = None,
    parent_guid: str | None = None,
    parent_image: str | None = None,
    file_hash: str | None = None,
    user: str | None = None,
    details: dict[str, str] | None = None,
    raw: str = "",
) -> Event:
    return Event(
        event_id=event_id,
        timestamp=BASE + timedelta(seconds=offset),
        host="host",
        source=source,
        source_event_id=source_event_id,
        category=category,
        image=image,
        pid=pid,
        process_guid=process_guid,
        parent_guid=parent_guid,
        parent_image=parent_image,
        file_hash=file_hash,
        user=user,
        details=details or {},
        raw=raw,
    )


def baseline_events() -> list[Event]:
    values = []
    for source in (
        "sysmon", "defender", "windows_eventlog", "zone_identifier",
        "windows_wfp", "windows_services", "scheduled_tasks", "targeted_analysis",
        "powershell_operational", "windows_security", "windows_system", "chromium_history",
    ):
        values.append(event(f"{source}-old", source, "baseline", -86400))
        values.append(event(f"{source}-new", source, "baseline", 86400))
    return values


def fixture_query(events: list[Event] | None = None):
    store = SQLiteStore(":memory:")
    store.add_many(baseline_events() + (events or []))
    for source in (
        "sysmon", "defender", "windows_eventlog", "zone_identifier",
        "windows_wfp", "windows_services", "scheduled_tasks", "targeted_analysis",
        "powershell_operational", "windows_security", "windows_system", "chromium_history",
    ):
        metadata: dict[str, object] = {}
        if source in {"sysmon", "defender", "windows_eventlog", "powershell_operational", "windows_security", "windows_system"}:
            retention = {"status": "known", "oldest_timestamp": (BASE - timedelta(days=2)).isoformat()}
            metadata["retention"] = [retention, dict(retention)] if source == "windows_eventlog" else retention
        if source == "sysmon":
            metadata["sysmon_config"] = {"rule_coverage": {"groups": {"ProcessCreate": {}}, "known_event_ids": [1], "unknown_rule_groups": []}}
        if source == "windows_security":
            metadata["audit_policy"] = {
                "Logon": {"success_enabled": True, "failure_enabled": True},
                "Process Creation": {"success_enabled": True},
                "System Extension": {"success_enabled": True},
                "Other Object Access Events": {"success_enabled": True},
                "User Account Management": {"success_enabled": True},
                "Security Group Management": {"success_enabled": True},
            }
            metadata["event_policy"] = {
                str(event_id): policy
                for event_id, policy in (
                    (4624, "Logon"), (4625, "Logon"), (4688, "Process Creation"),
                    (4697, "System Extension"), (4698, "Other Object Access Events"),
                    (4720, "User Account Management"), (4732, "Security Group Management"),
                )
            }
            metadata["command_line_audit_policy"] = {"enabled": True}
        if source == "powershell_operational":
            metadata["script_block_audit_policy"] = {"enabled": True}
        store.record_collection_run(
            source=source,
            collected_at=BASE,
            started_at=BASE,
            completed_at=BASE,
            oldest_available=BASE - timedelta(days=1),
            newest_available=BASE + timedelta(days=1),
            config_hash=None,
            inserted=0,
            duplicates=0,
            source_metadata=metadata,
        )
    return store, Query(store)


def detection_event(event_id: str = "detection", offset: int = 0, **details: str) -> Event:
    data = {
        "detection_id": "incident-1",
        "threat_name": "Lab sample",
        "threat_id": "42",
        "file_path": r"C:\Users\test\Downloads\sample.exe",
    }
    data.update(details)
    if "details_source_url" in data:
        data["source_url"] = data.pop("details_source_url")
    return event(event_id, "defender", "defender_detection", offset,
                 source_event_id=1116, details=data)


def detection_anchor(ev: Event) -> Anchor:
    return Anchor("detection", ev, ev.timestamp - timedelta(seconds=120), ev.timestamp + timedelta(seconds=120))


def window_anchor() -> Anchor:
    return Anchor("window", None, BASE - timedelta(minutes=1), BASE + timedelta(minutes=1))


def test_each_rule_returns_a_check_record_when_empty() -> None:
    store, query = fixture_query()
    try:
        result = run_investigation(query, window_anchor())
    finally:
        store.close()
    assert {check.rule_id for check in result.checks} == {rule.__name__ for rule in RULES}
    assert all(check.found == 0 for check in result.checks)
    assert all(check.coverage_status != "unknown" for check in result.checks)
    assert any(check.coverage_status == "partial" for check in result.checks)


def test_av_detection_rule_finds_sibling_events_and_non_detection_is_empty() -> None:
    detection = detection_event()
    action = event("action", "defender", "defender_action", 1,
                   source_event_id=1117, details={"detection_id": "incident-1", "action": "Quarantined"})
    store, query = fixture_query([detection, action])
    try:
        result = run_investigation(query, detection_anchor(detection))
        empty_store, empty_query = fixture_query()
        try:
            empty = run_investigation(empty_query, window_anchor(), [RULES[0]])
        finally:
            empty_store.close()
    finally:
        store.close()
    finding = next(item for item in result.findings if item.rule_id == "av_detection")
    assert finding.strength == "strong"
    assert finding.evidence == ("detection", "action")
    assert "Quarantined" in finding.claim
    assert empty.findings == ()
    assert empty.checks[0].found == 0


def test_av_detection_groups_repeated_detection_action_pairs() -> None:
    first = detection_event("detection-a")
    repeated = event(
        "detection-b",
        "defender",
        "defender_detection",
        1,
        source_event_id=1116,
        details={
            "detection_id": "incident-1",
            "threat_name": "Lab sample",
            "file_path": r"C:\Users\test\Downloads\sample.exe",
        },
    )
    action = event(
        "action",
        "defender",
        "defender_action",
        2,
        source_event_id=1117,
        details={"detection_id": "incident-1", "action": "Quarantined"},
    )
    store, query = fixture_query([first, repeated, action])
    try:
        coverage = coverage_for_window(query, BASE - timedelta(days=1), BASE + timedelta(days=1))
        result = RULES[0](query, window_anchor(), coverage)
    finally:
        store.close()
    assert len(result.findings) == 1
    assert set(result.findings[0].evidence) == {"detection-a", "detection-b", "action"}
    assert "recorded action: Quarantined" in result.findings[0].claim
    assert "quarantine action" in result.findings[0].needed_followup


def test_download_source_rule_matches_detection_url_and_download_tag_filename() -> None:
    detection = detection_event(details_source_url="https://origin.example/a?token=secret")
    tag = event("tag", "zone_identifier", "download_tag", 2,
                details={"target_file": r"C:\Users\test\Downloads\sample.exe", "host_url": "https://host.example/file?token=x"})
    store, query = fixture_query([detection, tag])
    try:
        coverage = coverage_for_window(query, BASE - timedelta(days=1), BASE + timedelta(days=1))
        finding_result = RULES[1](query, detection_anchor(detection), coverage)
    finally:
        store.close()
    assert len(finding_result.findings) == 1
    assert "origin.example" in finding_result.findings[0].claim
    assert "host.example" in finding_result.findings[0].claim
    assert "weak download-source context" in finding_result.findings[0].claim.casefold()
    assert "not confirmed provenance" in finding_result.findings[0].claim
    assert "token" not in finding_result.findings[0].claim
    assert finding_result.check.found == 1


def test_about_internet_is_not_treated_as_a_download_source() -> None:
    detection = detection_event(details_source_url="about:internet")
    store, query = fixture_query([detection])
    try:
        coverage = coverage_for_window(query, BASE - timedelta(days=1), BASE + timedelta(days=1))
        result = RULES[1](query, detection_anchor(detection), coverage)
    finally:
        store.close()
    assert result.findings == ()


def test_threat_setting_rule_finds_matching_threat_id_only() -> None:
    detection = detection_event()
    changed = event("setting", "defender", "defender_config_change", 20, source_event_id=5007,
                    details={"setting": r"ThreatIDDefaultAction\42"})
    unrelated = event("other-setting", "defender", "defender_config_change", 30, source_event_id=5007,
                      details={"setting": r"ThreatIDDefaultAction\99"})
    store, query = fixture_query([detection, changed, unrelated])
    try:
        result = run_investigation(query, detection_anchor(detection))
    finally:
        store.close()
    matches = [item for item in result.findings if item.rule_id == "threat_setting_changed"]
    assert len(matches) == 1
    assert matches[0].evidence == ("setting", "detection")


def test_persistence_rule_finds_run_key_ignores_unrelated_and_baseline_downgrades() -> None:
    process = event("process", "sysmon", "process_create", 0, image=r"C:\Tools\setup.exe",
                    process_guid="g1", pid=10)
    detection = detection_event()
    detection = Event(**{**detection.__dict__, "pid": 10, "details": {**detection.details, "process_start_utc": BASE.strftime("%Y-%m-%dT%H:%M:%S.%fZ")}})
    run_key = event("run-key", "sysmon", "registry_set", 2, image=r"C:\Tools\setup.exe",
                    process_guid="g1", details={"target_object": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"})
    unrelated = event("unrelated", "sysmon", "registry_set", 3, image=r"C:\Tools\setup.exe",
                      process_guid="g1", details={"target_object": r"HKCU\Software\Unrelated\Value"})
    edge_key = event("edge-key", "sysmon", "registry_set", 4, image=r"C:\Program Files\Microsoft\Edge\MSEDGE.EXE",
                     process_guid="g1", details={"target_object": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch"})
    store, query = fixture_query([process, detection, run_key, unrelated, edge_key])
    try:
        result = run_investigation(query, detection_anchor(detection), [RULES[3]])
        related = related_processes(query, detection_anchor(detection))
    finally:
        store.close()
    assert {item.evidence[0] for item in result.findings} == {"run-key", "edge-key"}
    assert next(item for item in result.findings if "Edge" in item.claim).strength == "weak"
    assert "Matches routine activity:" in next(item for item in result.findings if "Edge" in item.claim).routine_note
    assert "unrelated" not in " ".join(item.claim for item in result.findings)
    assert any(item.event_id == "process" for item in related)
    assert is_routine(edge_key) == BASELINE[0]
    vmware_child = event(
        "vmware-child", "sysmon", "process_create", 0,
        image=r"C:\Windows\System32\ipconfig.exe",
        parent_image=r"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe",
    )
    assert is_routine(vmware_child) == BASELINE[1]


def test_log_clear_rule_matches_actor_process_image() -> None:
    clear = event("clear", "windows_eventlog", "log_cleared", 10, pid=99,
                  user="operator", details={"cleared_channel": "System", "client_pid": "99"})
    process = event("actor", "sysmon", "process_create", 5, pid=99, image=r"C:\Windows\System32\wevtutil.exe",
                    process_guid="actor-guid")
    store, query = fixture_query([clear, process])
    try:
        result = run_investigation(query, window_anchor(), [RULES[4]])
    finally:
        store.close()
    finding = result.findings[0]
    assert "System log was cleared by account operator through wevtutil.exe" in finding.claim
    assert finding.evidence == ("clear", "actor")


def test_service_and_task_findings_require_their_collectors_not_sysmon() -> None:
    service = event(
        "service-change",
        "windows_services",
        "service_entry",
        0,
        details={"service_name": "ExampleService"},
    )
    task = event(
        "task-change",
        "scheduled_tasks",
        "scheduled_task",
        1,
        details={"task_name": r"\ExampleTask"},
    )
    store = SQLiteStore(":memory:")
    store.add_many([service, task])
    for source in ("windows_services", "scheduled_tasks"):
        store.record_collection_run(
            source=source,
            collected_at=BASE,
            started_at=BASE,
            completed_at=BASE,
            oldest_available=BASE - timedelta(hours=1),
            newest_available=BASE + timedelta(hours=1),
            config_hash=None,
            inserted=0,
            duplicates=0,
        )
    try:
        coverage = coverage_for_window(Query(store), BASE - timedelta(minutes=1), BASE + timedelta(minutes=1))
        result = RULES[8](Query(store), window_anchor(), coverage)
    finally:
        store.close()
    finding = result.findings[0]
    assert finding.required_sources == ("windows_services", "scheduled_tasks")
    assert finding.coverage_status == "covered"


def test_security_service_install_uses_security_source_coverage() -> None:
    service = event(
        "security-service-install",
        "windows_security",
        "security_service_install",
        0,
        details={"servicename": "NewService", "servicefilename": "C:\\Temp\\svc.exe"},
    )
    store, query = fixture_query([service])
    try:
        coverage = coverage_for_window(query, BASE - timedelta(minutes=1), BASE + timedelta(minutes=1))
        result = RULES[8](query, window_anchor(), coverage)
    finally:
        store.close()
    assert result.findings
    assert result.findings[0].evidence == ("security-service-install",)
    assert result.findings[0].required_sources == ("windows_security",)


def test_recorder_gap_rule_finds_restart_and_drop_report() -> None:
    restart = event("restart", "sysmon", "sensor_state", 0, details={"state": "Started"})
    drop = event("drop", "sysmon", "sensor_health", 1, details={"sysmon_error_id": "QUEUE"})
    store, query = fixture_query([restart, drop])
    try:
        result = run_investigation(query, window_anchor(), [RULES[5]])
    finally:
        store.close()
    assert {finding.evidence[0] for finding in result.findings} == {"restart", "drop"}
    assert all(finding.coverage_status == "partial" for finding in result.findings)


def test_outcomes_for_detection_strength_and_coverage() -> None:
    detection = detection_event()
    store, query = fixture_query([detection])
    try:
        av = run_investigation(query, detection_anchor(detection), [RULES[0]])
        strong = run_investigation(query, detection_anchor(detection), [lambda q, a, c: RuleResult(
            (Finding("test", "claim", ("id",), "strong", (), ("sysmon",), "covered", "follow-up"),),
            CheckRecord("test", "Checked records.", 1, "covered", ()),
        )])
        weak_twice = run_investigation(query, window_anchor(), [
            lambda q, a, c: RuleResult((Finding("one", "claim", ("id1",), "weak", (), ("sysmon",), "covered", "follow-up"),), CheckRecord("one", "Checked.", 1, "covered", ())),
            lambda q, a, c: RuleResult((Finding("two", "claim", ("id2",), "weak", (), ("sysmon",), "covered", "follow-up"),), CheckRecord("two", "Checked.", 1, "covered", ())),
        ])
        nothing = run_investigation(query, window_anchor(), [lambda q, a, c: RuleResult((), CheckRecord("none", "Checked no events.", 0, "covered", ()))])
    finally:
        store.close()
    assert av.outcome == "av_detection_present"
    assert strong.outcome == "indicators_present"
    assert weak_twice.outcome == "indicators_present"
    assert nothing.outcome == "nothing_found_with_coverage"

    # A recorder event makes coverage incomplete; an empty result cannot imply absence.
    gap = event("gap", "sysmon", "sensor_health", 0, details={"sysmon_error_id": "QUEUE"})
    partial_store, partial_query = fixture_query([gap])
    try:
        partial = run_investigation(partial_query, window_anchor(), [
            lambda q, a, c: RuleResult((), CheckRecord("none", "Checked records.", 0, "partial", ("gap recorded",)))
        ])
    finally:
        partial_store.close()
    assert partial.outcome == "insufficient_evidence"
    assert "could not confirm" in partial.checks[0].checked.casefold()


def test_rule_exception_does_not_stop_later_rules() -> None:
    def broken(query, anchor, coverage):
        raise RuntimeError("private exception detail")

    def later(query, anchor, coverage):
        return RuleResult((), CheckRecord("later", "Checked records.", 0, "covered", ()))

    store, query = fixture_query()
    try:
        result = run_investigation(query, window_anchor(), [broken, later])
    finally:
        store.close()
    assert [check.rule_id for check in result.checks] == ["broken", "later"]
    assert "RuntimeError" in result.checks[0].checked
    assert "private exception detail" not in result.checks[0].checked


def test_renderer_authored_text_has_no_forbidden_words_and_never_prints_raw_xml() -> None:
    detection = detection_event(details_source_url="https://example.org/file.zip")
    detection = Event(**{**detection.__dict__, "details": {**detection.details, "file_path": r"C:\Users\test\Downloads\file.zip"}, "raw": "<Event>secret</Event>"})
    action = event("action", "defender", "defender_action", 1, source_event_id=1117,
                   details={"detection_id": "incident-1", "action": "Quarantined"})
    process = event("process", "sysmon", "process_create", 0, image=r"C:\Tools\tool.exe",
                    process_guid="g1", pid=10)
    detection = Event(**{**detection.__dict__, "pid": 10, "details": {**detection.details, "process_start_utc": BASE.strftime("%Y-%m-%dT%H:%M:%S.%fZ")}})
    reg = event("reg", "sysmon", "registry_set", 2, image="tool.exe", process_guid="g1",
                details={"target_object": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Bad"})
    clear = event("clear", "windows_eventlog", "log_cleared", 4, pid=99, user="operator",
                  details={"cleared_channel": "Security", "client_pid": "99"})
    net = event("gap", "sysmon", "sensor_health", 5, details={"sysmon_error_id": "QUEUE"})
    conn = event("conn", "sysmon", "network_connect", 5, image=r"C:\Tools\tool.exe", process_guid="g1",
                 details={"DestinationIp": "203.0.113.9", "DestinationPort": "443"})
    file_ev = event("file-c", "sysmon", "file_create", 5, image=r"C:\Tools\tool.exe", process_guid="g1",
                    details={"TargetFilename": r"C:\Tools\dropped.dll"})
    setting = event("setting", "defender", "defender_config_change", 6, source_event_id=5007,
                    details={"setting": r"ThreatIDDefaultAction\42"})
    tag = event("tag", "zone_identifier", "download_tag", 7,
                details={"target_file": r"C:\Users\test\Downloads\file.zip", "host_url": "https://example.org/file.zip"})
    script = event(
        "script-block", "powershell_operational", "powershell_script_block", 7,
        source_event_id=4104,
        details={"script_text_length": "38", "path": r"C:\Users\test\script.ps1"},
        raw="<Event>script content</Event>",
    )
    account = event(
        "account-change", "windows_security", "security_account_create", 7,
        source_event_id=4720, user="new-user",
        details={"targetusername": "new-user", "subjectusername": "administrator"},
    )
    tool_ev = event("tool-1", "targeted_analysis", "tool_analysis", 8, source_event_id=0,
                    image=r"C:\Users\test\Downloads\file.zip",
                    details={"tool_name": "signature_check", "file_name": "file.zip", "input_hash": "a" * 64, "signature_status": "Valid"})
    store, query = fixture_query([
        detection, action, process, reg, clear, net, conn, file_ev, setting, tag,
        script, account, tool_ev,
    ])
    try:
        result = run_investigation(query, detection_anchor(detection))
        rendered = render_investigation(result).casefold()
    finally:
        store.close()
    assert_no_forbidden_words(rendered)
    assert "<event" not in rendered
    assert all(finding.evidence and all(finding.evidence) for finding in result.findings)
    assert all(
        finding.required_sources
        and finding.benign_alternatives
        and finding.strength in {"weak", "strong"}
        and finding.needed_followup
        and finding.routine_note
        for finding in result.findings
    )
    expected_rules = {rule.__name__ for rule in RULES if rule.__name__ != "browser_history_downloads"}
    assert {finding.rule_id for finding in result.findings} == expected_rules
    assert _OUTCOME_TEXT["nothing_found_with_coverage"] == (
        "Nothing notable was found in the records, and the recorders covered this period. "
        "This does not rule out activity that no recorder captured."
    )
    for authored_text in [*_OUTCOME_TEXT.values(), *_runtime_string_literals()]:
        assert_no_forbidden_words(authored_text)


def test_renderer_preserves_evidence_text_and_never_prints_raw_xml() -> None:
    detection = detection_event(details_source_url="https://virus-total.example/attack-guide.pdf?token=secret")
    detection = Event(**{
        **detection.__dict__,
        "pid": 10,
        "details": {
            **detection.details,
            "file_path": r"C:\Users\test\Downloads\attack-guide.pdf",
            "process_start_utc": BASE.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        },
        "raw": "<Event>private XML</Event>",
    })
    process = event("process", "sysmon", "process_create", 0, image=r"C:\Tools\safe_cleaner.exe",
                    process_guid="g1", pid=10)
    registry = event("registry", "sysmon", "registry_set", 2, image=r"C:\Tools\safe_cleaner.exe",
                     process_guid="g1", details={"target_object": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Entry"})
    store, query = fixture_query([detection, process, registry])
    try:
        rendered = render_investigation(run_investigation(query, detection_anchor(detection))).casefold()
    finally:
        store.close()
    assert "safe_cleaner.exe" in rendered
    assert "virus-total.example" in rendered
    assert "attack-guide.pdf" in rendered
    assert "recorded text" not in rendered
    assert "<event" not in rendered


def test_network_activity_without_process_source_is_reported_unattributed() -> None:
    connection = event(
        "unattributed-connection",
        "sysmon",
        "network_connect",
        0,
        image=r"C:\Apps\browser.exe",
        details={"DestinationIp": "203.0.113.20", "DestinationPort": "443"},
    )
    store, query = fixture_query([connection])
    try:
        coverage = coverage_for_window(query, window_anchor().start, window_anchor().end)
        result = RULES[7](query, window_anchor(), coverage)
    finally:
        store.close()

    finding = result.findings[0]
    assert finding.evidence == ("unattributed-connection",)
    assert "time window only" in finding.claim
    assert "not confirmed to a process instance" in finding.claim
    assert "203.0.113.20:443" in finding.claim


def test_cli_investigate_runs_on_database_with_and_without_detections(tmp_path, capsys) -> None:
    db = tmp_path / "findings.db"
    with SQLiteStore(str(db)) as store:
        store.add(detection_event())
    assert main(["investigate", "--days", "7", "--db", str(db)]) == 0
    assert "Outcome" in capsys.readouterr().out

    empty_db = tmp_path / "empty-findings.db"
    assert main(["investigate", "--db", str(empty_db)]) == 0
    output = capsys.readouterr().out
    assert "What was checked" in output
    assert "Limits" in output

    assert main(["investigate", "--days", "7", "--timeline", "--db", str(db)]) == 0
    timeline_output = capsys.readouterr().out
    assert "Outcome" in timeline_output
    assert "Timeline" in timeline_output
    assert "detection" in timeline_output

