from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

from ichnos.coverage import coverage_for_window
from ichnos.findings.baseline import BASELINE, burst_context
from ichnos.findings.facts import build_evidence_facts, group_event_bursts
from ichnos.findings.engine import run_investigation
from ichnos.findings.models import Anchor
from ichnos.findings.rules import account_changes, powershell_script_blocks, threat_setting_changed
from ichnos.findings.scenarios import (
    ScenarioAnswerKey,
    ScenarioQuestion,
    score_investigation,
)
from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from tests.test_findings import fixture_query

BASE = datetime(2026, 12, 27, 1, 0, tzinfo=timezone.utc)


def _event(
    event_id: str,
    category: str,
    *,
    offset_ms: int = 0,
    source: str = "sysmon",
    source_event_id: int = 1,
    process_guid: str | None = None,
    pid: int | None = None,
    image: str | None = None,
    user: str | None = None,
    file_hash: str | None = None,
    details: dict[str, object] | None = None,
) -> Event:
    return Event(
        event_id=event_id,
        timestamp=BASE + timedelta(milliseconds=offset_ms),
        host="phase2c-host",
        source=source,
        source_event_id=source_event_id,
        category=category,
        process_guid=process_guid,
        pid=pid,
        image=image,
        user=user,
        file_hash=file_hash,
        details=details or {},
    )


def test_typed_facts_keep_event_provenance_and_do_not_join_pid_only_events() -> None:
    process = _event(
        "proc",
        "process_create",
        process_guid="{instance-1}",
        pid=400,
        image=r"C:\Users\analyst\Downloads\tool.exe",
        file_hash="a" * 64,
        user="analyst",
    )
    network = _event(
        "net",
        "network_connect",
        source_event_id=3,
        process_guid="{instance-1}",
        details={"DestinationIp": "203.0.113.9", "DestinationPort": "443"},
    )
    persistence = _event(
        "registry",
        "registry_set",
        source_event_id=13,
        process_guid="{instance-1}",
        details={"target_object": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Example"},
    )
    listen = _event(
        "listen",
        "wfp_listen",
        source="windows_wfp",
        source_event_id=5154,
        details={"source_address": "127.0.0.1", "source_port": "8080", "protocol": "tcp"},
    )
    same_name_other_source = _event(
        "same-name-other-source",
        "security_logon",
        source="windows_security",
        source_event_id=4624,
        user="analyst",
    )
    pid_only = _event(
        "pid-only", "network_connect", source_event_id=3, pid=400,
        details={"DestinationIp": "203.0.113.10"},
    )

    facts = build_evidence_facts([
        process, network, persistence, listen, pid_only, same_name_other_source,
    ])

    assert {fact.subject.kind for fact in facts} >= {"process", "account"}
    assert {fact.object.kind for fact in facts if fact.object is not None} >= {
        "file", "endpoint", "persistence",
    }
    endpoint = next(
        fact for fact in facts
        if fact.relation == "network_activity" and "net" in fact.evidence_event_ids
    )
    assert endpoint.evidence_event_ids == ("net",)
    assert endpoint.uncertainty == "none"
    listening_endpoint = next(
        fact for fact in facts
        if fact.relation == "network_activity" and "listen" in fact.evidence_event_ids
    )
    assert "127.0.0.1|port:8080" in listening_endpoint.object.key
    account = next(
        fact for fact in facts
        if fact.subject.kind == "account" and "proc" in fact.evidence_event_ids
    )
    assert account.evidence_event_ids == ("proc",)
    assert account.uncertainty == "ambiguous"
    assert "actor or target" in account.uncertainty_note
    account_identities = {
        fact.subject.key for fact in facts if fact.subject.kind == "account"
    }
    assert len(account_identities) == 2
    process_keys = {
        fact.subject.key for fact in facts
        if fact.subject.kind == "process" and fact.relation == "network_activity"
    }
    assert process_keys == {
        "phase2c-host|sysmon|guid:{instance-1}",
        "phase2c-host|event:listen",
        "phase2c-host|event:pid-only",
    }
    persistence_fact = next(fact for fact in facts if fact.relation == "changed_persistence")
    assert persistence_fact.evidence_event_ids == ("registry",)


def test_burst_groups_are_exact_bounded_and_provenance_preserving() -> None:
    first = _event(
        "first", "defender_config_change", source="defender", source_event_id=5007,
        details={"setting": r"ThreatIDDefaultAction\42"},
    )
    second = _event(
        "second", "defender_config_change", offset_ms=500, source="defender",
        source_event_id=5007, details={"setting": r"ThreatIDDefaultAction\42"},
    )
    outside = _event(
        "outside", "defender_config_change", offset_ms=1600, source="defender",
        source_event_id=5007, details={"setting": r"ThreatIDDefaultAction\42"},
    )
    other_source = _event(
        "other-source", "defender_config_change", offset_ms=700,
        source="windows_eventlog", source_event_id=5007,
        details={"setting": r"ThreatIDDefaultAction\42"},
    )

    groups = group_event_bursts([outside, other_source, second, first])

    assert [group.event_ids for group in groups] == [
        ("first", "second"),
        ("other-source",),
        ("outside",),
    ]
    assert groups[0].count == 2
    assert groups[0].identity_uncertainty == "unknown"
    assert {event_id for group in groups for event_id in group.event_ids} == {
        "first", "second", "outside", "other-source",
    }


def test_phase2c_rules_cover_implemented_sources_and_keep_baseline_context() -> None:
    detection = _event(
        "detection",
        "defender_detection",
        source="defender",
        source_event_id=1116,
        details={"threat_id": "42"},
    )
    config_changes = [
        _event(
            f"setting-{index}",
            "defender_config_change",
            offset_ms=index * 10,
            source="defender",
            source_event_id=5007,
            details={"setting": r"ThreatIDDefaultAction\42"},
        )
        for index in range(45)
    ]
    blocks = [
        _event(
            f"script-{index}",
            "powershell_script_block",
            offset_ms=index * 200,
            source="powershell_operational",
            source_event_id=4104,
            details={"script_text_length": "51", "path": r"C:\Users\analyst\script.ps1"},
        )
        for index in range(2)
    ]
    accounts = [
        _event(
            f"account-{index}",
            "security_account_create",
            offset_ms=index * 100,
            source="windows_security",
            source_event_id=4720,
            user="new-user",
            details={"targetusername": "new-user", "subjectusername": "admin"},
        )
        for index in range(2)
    ]
    wrong_source = [
        _event(
            "wrong-source-script",
            "powershell_script_block",
            source="sysmon",
            source_event_id=4104,
        ),
        _event(
            "wrong-source-account",
            "security_account_create",
            source="defender",
            source_event_id=4720,
        ),
        _event(
            "wrong-id-script",
            "powershell_script_block",
            source="powershell_operational",
            source_event_id=1,
        ),
        _event(
            "wrong-id-account",
            "security_account_create",
            source="windows_security",
            source_event_id=1,
        ),
    ]
    anchor = Anchor("detection", detection, BASE - timedelta(seconds=1), BASE + timedelta(seconds=2))
    store, query = fixture_query([detection, *config_changes, *blocks, *accounts, *wrong_source])
    try:
        coverage = coverage_for_window(query, anchor.start, anchor.end)
        setting_result = threat_setting_changed(query, anchor, coverage)
        script_result = powershell_script_blocks(query, anchor, coverage)
        account_result = account_changes(query, anchor, coverage)
    finally:
        store.close()

    assert len(setting_result.findings) == 1
    setting_finding = setting_result.findings[0]
    assert len(setting_finding.evidence) == 46
    assert "high-rate context" in setting_finding.routine_note
    assert "does not establish that the change was benign" in setting_finding.routine_note
    assert len(script_result.findings) == 1
    assert script_result.findings[0].evidence == ("script-0", "script-1")
    assert script_result.findings[0].required_sources == ("powershell_operational",)
    assert "script block is not" in script_result.findings[0].routine_note.casefold()
    assert len(account_result.findings) == 1
    assert account_result.findings[0].evidence == ("account-0", "account-1")
    assert "not assumed to identify the actor" in account_result.findings[0].claim
    assert account_result.findings[0].required_sources == ("windows_security",)
    assert BASELINE[2].added == "2026-12-27"


def test_scenario_answers_with_optional_sysmon_and_history_sources() -> None:
    from tests.test_findings import BASE as FIXTURE_BASE

    base_anchor = Anchor(
        "window",
        None,
        FIXTURE_BASE - timedelta(seconds=1),
        FIXTURE_BASE + timedelta(seconds=2),
    )
    account = replace(
        _event(
            "account-core",
            "security_account_create",
            source="windows_security",
            source_event_id=4720,
            user="new-user",
            details={"targetusername": "new-user", "targetsid": "S-1-5-21-example"},
        ),
        timestamp=FIXTURE_BASE,
    )
    process = replace(
        _event(
            "process-optional",
            "process_create",
            process_guid="{optional-process}",
            pid=900,
            image=r"C:\Users\analyst\Downloads\sample.exe",
        ),
        timestamp=FIXTURE_BASE + timedelta(milliseconds=100),
    )
    history = replace(
        _event(
            "history-optional",
            "browser_download",
            source="chromium_history",
            source_event_id=0,
            details={"file_name": "sample.exe", "url_chain": ["https://example.test/sample.exe"]},
        ),
        timestamp=FIXTURE_BASE + timedelta(milliseconds=200),
    )

    measurements: list[tuple[bool, bool, int, str]] = []
    for include_sysmon, include_history in (
        (False, False), (True, False), (False, True), (True, True),
    ):
        events = [account]
        if include_sysmon:
            events.append(process)
        if include_history:
            events.append(history)
        store, query = fixture_query(events)
        try:
            result = run_investigation(query, base_anchor)
        finally:
            store.close()

        questions = [
            ScenarioQuestion(
                "account", "D", "Which account was recorded?", "answered",
                required_rule_ids=("account_changes",),
                required_evidence_ids=("account-core",),
                required_claim_terms=("new-user",),
            ),
            ScenarioQuestion(
                "sysmon", "B", "Was a Sysmon process recorded?",
                "answered" if include_sysmon else "missing",
                required_rule_ids=("process_activity",) if include_sysmon else (),
                required_evidence_ids=("process-optional",) if include_sysmon else (),
                required_claim_terms=("sample.exe",) if include_sysmon else (),
                forbidden_rule_ids=() if include_sysmon else ("process_activity",),
                forbidden_evidence_ids=() if include_sysmon else ("process-optional",),
            ),
            ScenarioQuestion(
                "history", "A", "Was a copied browser download recorded?",
                "answered" if include_history else "missing",
                required_rule_ids=("browser_history_downloads",) if include_history else (),
                required_evidence_ids=("history-optional",) if include_history else (),
                required_claim_terms=("sample.exe",) if include_history else (),
                forbidden_rule_ids=() if include_history else ("browser_history_downloads",),
                forbidden_evidence_ids=() if include_history else ("history-optional",),
            ),
        ]
        expected_outcome = (
            "indicators_present" if include_sysmon or include_history
            else "insufficient_evidence"
        )
        key = ScenarioAnswerKey(
            scenario_id=f"scenario-6-sysmon-{include_sysmon}-history-{include_history}",
            title="Account change with optional evidence sources",
            expected_outcome=expected_outcome,
            questions=tuple(questions),
        )
        score = score_investigation(result, key)
        assert score.passed, score
        measurements.append(
            (
                include_sysmon,
                include_history,
                len(result.findings),
                result.outcome,
            )
        )

    assert measurements == [
        (False, False, 1, "insufficient_evidence"),
        (True, False, 2, "indicators_present"),
        (False, True, 2, "indicators_present"),
        (True, True, 3, "indicators_present"),
    ]


def test_documented_baseline_burst_requires_threshold_and_exact_source() -> None:
    events = [
        _event(
            f"change-{index}",
            "defender_config_change",
            offset_ms=index * 20,
            source="defender",
            source_event_id=5007,
        )
        for index in range(45)
    ]

    context = burst_context(events)

    assert context is not None
    entry, event_ids = context
    assert entry.minimum_burst_count == 45
    assert len(event_ids) == 45
    assert burst_context(events[:44]) is None
    assert burst_context([replace_source(event, "windows_eventlog") for event in events]) is None
    assert burst_context([replace(event, source_event_id=1) for event in events]) is None


def test_account_change_finding_keeps_unknown_source_coverage_explicit() -> None:
    event = _event(
        "uncovered-account",
        "security_account_create",
        source="windows_security",
        source_event_id=4720,
        details={"targetusername": "new-user"},
    )
    with SQLiteStore() as store:
        store.add(event)
        query = Query(store)
        coverage = coverage_for_window(query, BASE - timedelta(seconds=1), BASE + timedelta(seconds=1))
        result = account_changes(
            query,
            Anchor("window", None, BASE - timedelta(seconds=1), BASE + timedelta(seconds=1)),
            coverage,
        )

    assert result.check.coverage_status == "unknown"
    assert result.findings[0].coverage_status == "unknown"
    assert result.findings[0].evidence == ("uncovered-account",)


def replace_source(event: Event, source: str) -> Event:
    return replace(event, source=source)
