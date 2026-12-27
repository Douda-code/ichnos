from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

from ichnos.findings.engine import run_investigation
from ichnos.findings.models import Anchor, Finding, InvestigationResult
from ichnos.findings.render import render_investigation
from ichnos.findings.scenarios import (
    ScenarioAnswerKey,
    ScenarioQuestion,
    score_investigation,
)
from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from tests.test_findings import assert_no_forbidden_words

BASE = datetime(2026, 12, 9, 1, 0, tzinfo=timezone.utc)


def _ev(
    event_id: str,
    source: str,
    category: str,
    offset: int = 0,
    *,
    source_event_id: int = 1,
    image: str | None = None,
    parent_image: str | None = None,
    pid: int | None = None,
    process_guid: str | None = None,
    parent_guid: str | None = None,
    file_hash: str | None = None,
    user: str | None = None,
    details: dict[str, object] | None = None,
) -> Event:
    return Event(
        event_id=event_id,
        timestamp=BASE + timedelta(seconds=offset),
        host="LAB-VM",
        source=source,
        source_event_id=source_event_id,
        category=category,
        image=image,
        parent_image=parent_image,
        pid=pid,
        process_guid=process_guid,
        parent_guid=parent_guid,
        file_hash=file_hash,
        user=user,
        details=details or {},
        raw="<Event>raw-ignored</Event>",
    )


def _coverage_brackets() -> list[Event]:
    events: list[Event] = []
    for source in (
        "sysmon", "defender", "windows_eventlog", "zone_identifier",
        "windows_wfp", "windows_services", "scheduled_tasks", "targeted_analysis",
    ):
        events.append(_ev(f"{source}-old", source, "baseline", -7200))
        events.append(
            _ev(
                f"{source}-new",
                source,
                "baseline",
                7200,
                details={"observed_at_utc": (BASE + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}
                if source == "zone_identifier"
                else {},
            )
        )
    return events


def _record_coverage_runs(store: SQLiteStore) -> None:
    for source in (
        "sysmon", "defender", "windows_eventlog", "zone_identifier",
        "windows_wfp", "windows_services", "scheduled_tasks", "targeted_analysis",
    ):
        store.record_collection_run(
            source=source,
            collected_at=BASE,
            started_at=BASE,
            completed_at=BASE,
            oldest_available=BASE - timedelta(hours=2),
            newest_available=BASE + timedelta(hours=2),
            config_hash=None,
            inserted=0,
            duplicates=0,
        )


def test_scenario_1_normal_7zip_install_passes_answer_key() -> None:
    events = [
        *_coverage_brackets(),
        _ev(
            "s1-tag",
            "zone_identifier",
            "download_tag",
            0,
            source_event_id=0,
            file_hash="1" * 64,
            details={
                "target_file": r"C:\Users\analyst\Downloads\7z2409-x64.exe",
                "host_url": "https://7-zip.org/a/7z2409-x64.exe",
                "referrer_url": "https://7-zip.org/download.html",
                "observed_at_utc": (BASE + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            },
        ),
        _ev(
            "s1-proc",
            "sysmon",
            "process_create",
            5,
            source_event_id=1,
            image=r"C:\Users\analyst\Downloads\7z2409-x64.exe",
            parent_image=r"C:\Windows\explorer.exe",
            pid=2100,
            process_guid="{s1-7z}",
            file_hash="1" * 64,
        ),
        _ev(
            "s1-term",
            "sysmon",
            "process_terminate",
            15,
            source_event_id=5,
            image=r"C:\Users\analyst\Downloads\7z2409-x64.exe",
            pid=2100,
            process_guid="{s1-7z}",
        ),
        _ev(
            "s1-net",
            "sysmon",
            "network_connect",
            -10,
            source_event_id=3,
            image=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            details={"DestinationIp": "198.51.100.77", "DestinationPort": "443"},
        ),
        _ev(
            "s1-reg",
            "sysmon",
            "registry_set",
            8,
            source_event_id=13,
            image=r"C:\Users\analyst\Downloads\7z2409-x64.exe",
            process_guid="{s1-7z}",
            details={"target_object": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\7zHelper"},
        ),
        _ev(
            "s1-file",
            "sysmon",
            "file_create",
            9,
            source_event_id=11,
            image=r"C:\Users\analyst\Downloads\7z2409-x64.exe",
            process_guid="{s1-7z}",
            details={"TargetFilename": r"C:\Program Files\7-Zip\7zFM.exe"},
        ),
    ]
    key = ScenarioAnswerKey(
        scenario_id="scenario-1-7zip",
        title="Normal 7-Zip install",
        expected_outcome="indicators_present",
        questions=(
            ScenarioQuestion(
                "Q1", "A", "Where did the installer come from?", "answered",
                required_rule_ids=("download_source",),
                required_evidence_ids=("s1-tag",),
                required_claim_terms=("7z2409-x64.exe", "7-zip.org"),
            ),
            ScenarioQuestion(
                "Q2", "B", "Which process ran?", "answered",
                required_rule_ids=("process_activity",),
                required_evidence_ids=("s1-proc", "s1-term"),
                required_claim_terms=("7z2409-x64.exe", "ended"),
            ),
            ScenarioQuestion(
                "Q3", "C", "What network activity occurred?", "partly",
                required_rule_ids=("network_activity",),
                required_evidence_ids=("s1-net",),
                required_claim_terms=("time window only",),
                required_caveat_terms=("configuration rule matches",),
                required_partial_terms=("time window only",),
            ),
            ScenarioQuestion(
                "Q4", "D", "What system changes occurred?", "answered",
                required_rule_ids=("persistence_writes", "system_changes"),
                required_evidence_ids=("s1-reg", "s1-file"),
                required_claim_terms=("7zFM.exe",),
            ),
        ),
    )

    with SQLiteStore() as store:
        store.add_many(events)
        _record_coverage_runs(store)
        result = run_investigation(Query(store), Anchor("window", None, BASE - timedelta(seconds=30), BASE + timedelta(seconds=30)))

    score = score_investigation(result, key)
    assert score.passed, score
    rendered = render_investigation(result)
    assert_no_forbidden_words(rendered)
    assert "raw-ignored" not in rendered
    assert "In-memory inspection (Step E)" in rendered


def test_scenario_2_eicar_quarantine_and_allow_passes_answer_key() -> None:
    proc_start = BASE.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    detection = _ev(
        "s2-def-1116",
        "defender",
        "defender_detection",
        2,
        source_event_id=1116,
        pid=3100,
        details={
            "detection_id": "det-eicar",
            "threat_id": "2147519003",
            "threat_name": "Tool:Win32/EICAR_Test_File",
            "action": "Quarantine",
            "file_path": r"C:\Users\analyst\Downloads\eicar.com",
            "source_url": "https://secure.eicar.org/eicar.com?token=abc",
            "process_start_utc": proc_start,
        },
    )
    events = [
        *_coverage_brackets(),
        _ev(
            "s2-proc",
            "sysmon",
            "process_create",
            0,
            source_event_id=1,
            image=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            pid=3100,
            process_guid="{s2-edge}",
        ),
        _ev(
            "s2-wfp",
            "windows_wfp",
            "wfp_connection",
            1,
            source_event_id=5156,
            pid=3100,
            image=r"\device\harddiskvolume3\program files (x86)\microsoft\edge\application\msedge.exe",
            details={"dest_address": "89.238.73.97", "dest_port": "443", "protocol": "tcp"},
        ),
        detection,
        _ev(
            "s2-def-1117",
            "defender",
            "defender_action",
            3,
            source_event_id=1117,
            pid=3100,
            details={"detection_id": "det-eicar", "action": "Quarantined", "process_start_utc": proc_start},
        ),
        _ev(
            "s2-def-5007",
            "defender",
            "defender_config_change",
            20,
            source_event_id=5007,
            details={"setting": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Threats\ThreatIDDefaultAction\2147519003"},
        ),
    ]
    key = ScenarioAnswerKey(
        scenario_id="scenario-2-eicar",
        title="EICAR quarantine and Allow setting",
        expected_outcome="av_detection_present",
        questions=(
            ScenarioQuestion(
                "Q1", "A", "What source URL was recorded?", "answered",
                required_rule_ids=("download_source",),
                required_evidence_ids=("s2-def-1116",),
                required_claim_terms=("secure.eicar.org",),
            ),
            ScenarioQuestion(
                "Q2", "B", "What did Defender detect and which process matched?", "answered",
                required_rule_ids=("av_detection", "process_activity"),
                required_evidence_ids=("s2-def-1116", "s2-def-1117", "s2-proc"),
                required_claim_terms=("msedge.exe",),
            ),
            ScenarioQuestion(
                "Q3", "C", "What network connections were recorded?", "partly",
                required_rule_ids=("network_activity",),
                required_evidence_ids=("s2-wfp",),
                required_claim_terms=("89.238.73.97:443", "5156/5154"),
                required_caveat_terms=("program name and time",),
                required_partial_terms=("program name and time",),
            ),
            ScenarioQuestion(
                "Q4", "D", "Did Defender threat settings change?", "partly",
                required_rule_ids=("threat_setting_changed",),
                required_evidence_ids=("s2-def-5007", "s2-def-1116"),
                required_claim_terms=("no user or process",),
                required_partial_terms=("no user or process",),
            ),
        ),
    )

    with SQLiteStore() as store:
        store.add_many(events)
        _record_coverage_runs(store)
        anchor = Anchor("detection", detection, BASE - timedelta(seconds=60), BASE + timedelta(seconds=60))
        result = run_investigation(Query(store), anchor)

    score = score_investigation(result, key)
    assert score.passed, score
    rendered = render_investigation(result)
    assert_no_forbidden_words(rendered)
    assert "token=abc" not in rendered
    assert all(item.status_matched for item in score.question_scores)


def test_scenario_3_log_clear_persistence_and_gap_passes_answer_key() -> None:
    events = [
        *_coverage_brackets(),
        _ev(
            "s3-proc",
            "sysmon",
            "process_create",
            0,
            source_event_id=1,
            image=r"C:\Windows\System32\wevtutil.exe",
            pid=4500,
            process_guid="{s3-wevt}",
        ),
        _ev(
            "s3-clear",
            "windows_eventlog",
            "log_cleared",
            5,
            source_event_id=1102,
            user="admin",
            details={"cleared_channel": "Security", "client_pid": "4500"},
        ),
        _ev(
            "s3-svc",
            "windows_security",
            "security_service_install",
            6,
            source_event_id=4697,
            image=r"C:\Temp\helper.exe",
            details={"servicename": "TempHelperSvc", "servicefilename": r"C:\Temp\helper.exe"},
        ),
        _ev(
            "s3-gap",
            "sysmon",
            "sensor_health",
            8,
            source_event_id=255,
            details={"sysmon_error_id": "QUEUE"},
        ),
    ]
    key = ScenarioAnswerKey(
        scenario_id="scenario-3-log-clear-persistence",
        title="Log clear, service persistence, and queue drop",
        expected_outcome="indicators_present",
        questions=(
            ScenarioQuestion(
                "Q1", "B", "What ran?", "answered",
                required_rule_ids=("process_activity",),
                required_evidence_ids=("s3-proc",),
                required_claim_terms=("wevtutil.exe",),
            ),
            ScenarioQuestion(
                "Q2", "D", "Were services or tasks registered?", "answered",
                required_rule_ids=("system_changes",),
                required_evidence_ids=("s3-svc",),
                required_claim_terms=("TempHelperSvc",),
            ),
            ScenarioQuestion(
                "Q3", "D", "Was a log cleared?", "answered",
                required_rule_ids=("log_cleared",),
                required_evidence_ids=("s3-clear", "s3-proc"),
                required_claim_terms=("Security", "wevtutil.exe"),
            ),
            ScenarioQuestion(
                "Q4", "D", "Were there recorder gaps?", "answered",
                required_rule_ids=("recorder_gaps",),
                required_evidence_ids=("s3-gap",),
                required_caveat_terms=("dropped events",),
            ),
            ScenarioQuestion(
                "Q5", "E", "Can logs confirm in-memory state?", "missing",
                required_caveat_terms=("Step E", "not included"),
            ),
        ),
    )

    with SQLiteStore() as store:
        store.add_many(events)
        _record_coverage_runs(store)
        result = run_investigation(Query(store), Anchor("window", None, BASE - timedelta(seconds=30), BASE + timedelta(seconds=30)))

    score = score_investigation(result, key)
    assert score.passed, score
    rendered = render_investigation(result)
    assert_no_forbidden_words(rendered)


def test_scenario_expected_status_is_scored_not_just_reported() -> None:
    result = InvestigationResult(
        anchor=Anchor("window", None, BASE, BASE),
        findings=(
            Finding(
                rule_id="network_activity",
                claim="Recorded connection; attribution is by program name and time.",
                evidence=("network-event",),
                strength="weak",
                benign_alternatives=(),
                required_sources=("sysmon",),
                coverage_status="covered",
                needed_followup="",
            ),
        ),
        checks=(),
        outcome="indicators_present",
        coverage_caveats=("Attribution by program name and time is not process-instance identity.",),
    )
    question = ScenarioQuestion(
        "Q1",
        "C",
        "Which program connected?",
        "answered",
        required_rule_ids=("network_activity",),
        required_evidence_ids=("network-event",),
        required_claim_terms=("recorded connection",),
        required_partial_terms=("program name and time",),
    )
    key = ScenarioAnswerKey("status-check", "Status check", "indicators_present", (question,))

    score = score_investigation(result, key)

    assert not score.passed
    assert score.question_scores[0].actual_status == "partly"
    assert not score.question_scores[0].status_matched
    partly_key = replace(key, questions=(replace(question, expected_status="partly"),))
    assert score_investigation(result, partly_key).passed
