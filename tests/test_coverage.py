from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ichnos.coverage import coverage_caveats, coverage_for_window
from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore

BASE = datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc)


def _event(
    event_id: str,
    source: str,
    category: str,
    timestamp: datetime,
    details: dict[str, str] | None = None,
) -> Event:
    return Event(
        event_id=event_id,
        timestamp=timestamp,
        host="host",
        source=source,
        source_event_id=1,
        category=category,
        details=details or {},
    )


def _source(report, name: str):
    return next(item for item in report.sources if item.source == name)


def _report(
    events: list[Event],
    start: datetime = BASE,
    end: datetime | None = None,
    margin: float = 300,
    runs: list[tuple[str, datetime | None, datetime | None, str]] | None = None,
):
    with SQLiteStore(":memory:") as store:
        store.add_many(events)
        for source, interval_start, interval_end, status in runs or []:
            metadata = {}
            if source in {"sysmon", "defender", "windows_eventlog", "powershell_operational", "windows_security", "windows_system"}:
                retention = {"channel": source, "status": "known", "oldest_timestamp": "2026-10-19T00:00:00Z"}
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
                metadata["coverage_note"] = "test fixture policy state"
            store.record_collection_run(
                source=source,
                collected_at=interval_start or BASE,
                started_at=interval_start or BASE,
                completed_at=interval_end or interval_start or BASE,
                oldest_available=interval_start,
                newest_available=interval_end,
                recording_start=interval_start,
                recording_end=interval_end,
                config_hash=None,
                inserted=0,
                duplicates=0,
                errors=["collector failed"] if status == "failed" else [],
                status=status,
                source_metadata=metadata,
            )
        return coverage_for_window(Query(store), start, end or start + timedelta(minutes=1), margin)


def _sysmon_brackets() -> list[Event]:
    return [
        _event("before", "sysmon", "process_create", BASE - timedelta(hours=1)),
        _event("after", "sysmon", "process_create", BASE + timedelta(hours=1)),
    ]


def test_coverage_is_unknown_without_events_or_outside_stored_range() -> None:
    empty = _report([])
    assert _source(empty, "sysmon").status == "unknown"

    old = _event("old", "sysmon", "process_create", BASE - timedelta(days=2))
    outside = _report([old], margin=60)
    assert _source(outside, "sysmon").status == "unknown"
    assert any("No successful collection run" in reason for reason in _source(outside, "sysmon").reasons)


def test_coverage_is_partial_at_oldest_and_newest_range_edges() -> None:
    oldest = BASE - timedelta(minutes=10)
    newest = BASE + timedelta(minutes=10)
    report = _report(
        [
            _event("oldest", "sysmon", "process_create", oldest),
            _event("newest", "sysmon", "process_create", newest),
        ],
        start=oldest - timedelta(seconds=1),
        end=newest + timedelta(seconds=1),
        margin=60,
        runs=[("sysmon", oldest, newest, "success")],
    )
    result = _source(report, "sysmon")
    assert result.status == "partial"
    assert any(oldest.strftime("%Y-%m-%dT%H:%M:%S") in reason for reason in result.reasons)
    assert any(newest.strftime("%Y-%m-%dT%H:%M:%S") in reason for reason in result.reasons)


def test_coverage_marks_restart_queue_drop_and_sysmon_clear_partial() -> None:
    restart = _event(
        "restart", "sysmon", "sensor_state", BASE,
        {"state": "Started"},
    )
    report = _report(
        _sysmon_brackets() + [restart],
        runs=[("sysmon", BASE - timedelta(hours=1), BASE + timedelta(hours=1), "success")],
    )
    result = _source(report, "sysmon")
    assert result.status == "partial"
    assert restart in result.events_of_interest
    assert any("service started" in reason and "2026-10-20T12:00:00" in reason for reason in result.reasons)

    drop = _event(
        "drop", "sysmon", "sensor_health", BASE + timedelta(seconds=20),
        {"sysmon_error_id": "QUEUE"},
    )
    dropped = _source(_report(
        _sysmon_brackets() + [drop],
        runs=[("sysmon", BASE - timedelta(hours=1), BASE + timedelta(hours=1), "success")],
    ), "sysmon")
    assert dropped.status == "partial"
    assert drop in dropped.events_of_interest
    assert any("dropped events" in reason and "2026-10-20T12:00:20" in reason for reason in dropped.reasons)

    clear = _event(
        "clear", "windows_eventlog", "log_cleared", BASE + timedelta(seconds=30),
        {"cleared_channel": "Microsoft-Windows-Sysmon/Operational"},
    )
    cleared = _source(_report(
        _sysmon_brackets() + [clear],
        runs=[("sysmon", BASE - timedelta(hours=1), BASE + timedelta(hours=1), "success")],
    ), "sysmon")
    assert cleared.status == "partial"
    assert clear in cleared.events_of_interest
    assert any("cleared" in reason and "2026-10-20T12:00:30" in reason for reason in cleared.reasons)


def test_unrelated_clear_does_not_affect_covered_sysmon_rule_scope() -> None:
    unrelated = _event(
        "clear-app", "windows_eventlog", "log_cleared", BASE,
        {"cleared_channel": "Application"},
    )
    report = _report(
        _sysmon_brackets() + [unrelated],
        runs=[("sysmon", BASE - timedelta(hours=1), BASE + timedelta(hours=1), "success")],
    )
    result = _source(report, "sysmon")
    assert result.status == "covered"
    assert any("rule filters remain conditional" in reason for reason in result.reasons)


def test_caveats_include_only_noncovered_sources_and_always_include_category_notes() -> None:
    restart = _event("restart", "sysmon", "sensor_state", BASE, {"state": "Started"})
    events = _sysmon_brackets() + [restart]
    runs = [("sysmon", BASE - timedelta(hours=1), BASE + timedelta(hours=1), "success")]
    for source in ("defender", "windows_eventlog", "zone_identifier"):
        events.extend(
            [
                _event(f"{source}-old", source, "other", BASE - timedelta(hours=1)),
                _event(f"{source}-new", source, "other", BASE + timedelta(hours=1)),
            ]
        )
        runs.append((source, BASE - timedelta(hours=1), BASE + timedelta(hours=1), "success"))
    report = _report(events, runs=runs)
    caveats = coverage_caveats(report)

    assert any("Coverage for sysmon is partial" in caveat for caveat in caveats)
    assert not any("Coverage for defender" in caveat for caveat in caveats)
    assert not any("Coverage for windows_eventlog" in caveat for caveat in caveats)
    assert not any("Coverage for zone_identifier" in caveat for caveat in caveats)
    assert len(report.category_notes) == 3
    assert all(note in caveats for note in report.category_notes)


def test_known_sysmon_rule_scope_can_be_covered_after_complete_read() -> None:
    events = [
        _event("old", "sysmon", "process_create", BASE - timedelta(hours=1)),
        _event("new", "sysmon", "process_create", BASE + timedelta(hours=1)),
    ]
    report = _report(
        events,
        runs=[("sysmon", BASE - timedelta(hours=1), BASE + timedelta(hours=1), "success")],
    )
    assert _source(report, "sysmon").status == "covered"
    assert any("rule filters remain conditional" in reason for reason in _source(report, "sysmon").reasons)
    assert _source(report, "sysmon").events_in_window == 0
    assert _source(report, "sysmon").successful_runs == 1


def test_bracketing_events_without_a_successful_run_do_not_prove_coverage() -> None:
    report = _report(_sysmon_brackets())
    result = _source(report, "sysmon")
    assert result.status == "unknown"
    assert result.successful_runs == 0
    assert any("timestamps alone do not prove" in reason for reason in result.reasons)


def test_successful_run_default_interval_uses_run_timing_not_events() -> None:
    report = _report(
        [],
        runs=[("windows_services", None, None, "success")],
    )
    result = _source(report, "windows_services")
    assert result.status == "partial"
    assert result.successful_runs == 1
    assert result.recording_intervals == ((BASE, BASE),)
    assert any("cover only part" in reason for reason in result.reasons)


def test_nonempty_source_is_covered_by_collection_interval_not_event_bounds() -> None:
    start = BASE
    end = BASE + timedelta(minutes=1)
    events = [
        _event("outside-old", "windows_services", "service_change", start - timedelta(days=5)),
        _event("within", "windows_services", "service_change", start + timedelta(seconds=30)),
        _event("outside-new", "windows_services", "service_change", end + timedelta(days=5)),
    ]
    result = _source(
        _report(
            events,
            start=start,
            end=end,
            runs=[("windows_services", start - timedelta(minutes=1), end + timedelta(minutes=1), "success")],
        ),
        "windows_services",
    )
    assert result.events_in_window == 1
    assert result.status == "covered"
    assert result.recording_intervals == (
        (start - timedelta(minutes=1), end + timedelta(minutes=1)),
    )


def test_event_bounds_do_not_cover_window_without_successful_interval() -> None:
    result = _source(
        _report(
            [
                _event("before", "windows_services", "service_change", BASE - timedelta(hours=1)),
                _event("after", "windows_services", "service_change", BASE + timedelta(hours=1)),
            ],
            runs=[("windows_services", BASE - timedelta(minutes=1), BASE, "success")],
        ),
        "windows_services",
    )
    assert result.status == "partial"
    assert result.recording_intervals == ((BASE - timedelta(minutes=1), BASE),)


def test_quiet_successful_collection_uses_observed_interval_without_event_span() -> None:
    start = BASE
    end = BASE + timedelta(minutes=1)
    report = _report(
        [],
        start=start,
        end=end,
        runs=[("windows_services", start, end, "success")],
    )
    source = _source(report, "windows_services")
    assert source.events_in_window == 0
    assert source.status == "covered"
    assert source.recording_intervals == ((start, end),)


def test_known_empty_event_log_is_not_partial_only_for_lack_of_records() -> None:
    start = BASE
    end = BASE + timedelta(minutes=1)
    with SQLiteStore(":memory:") as store:
        store.record_collection_run(
            source="windows_eventlog",
            collected_at=start,
            started_at=start,
            completed_at=end,
            oldest_available=None,
            newest_available=None,
            recording_start=start,
            recording_end=end,
            config_hash=None,
            inserted=0,
            duplicates=0,
            source_metadata={
                "retention": {"channel": "Security", "status": "empty"},
            },
        )
        report = coverage_for_window(Query(store), start, end)

    source = _source(report, "windows_eventlog")
    assert source.events_in_window == 0
    assert source.status == "covered"
    assert any("found no retained records" in reason for reason in source.reasons)


def test_unknown_security_audit_policy_prevents_covered_status() -> None:
    start = BASE
    end = BASE + timedelta(minutes=1)
    with SQLiteStore(":memory:") as store:
        store.record_collection_run(
            source="windows_security",
            collected_at=start,
            started_at=start,
            completed_at=end,
            oldest_available=start - timedelta(days=1),
            newest_available=None,
            recording_start=start,
            recording_end=end,
            config_hash=None,
            inserted=0,
            duplicates=0,
            source_metadata={
                "retention": {
                    "channel": "Security",
                    "status": "known",
                    "oldest_record_id": 1,
                    "oldest_timestamp": (start - timedelta(days=1)).isoformat(),
                },
                "audit_policy": {},
                "event_policy": {"4624": "Logon"},
                "command_line_audit_policy": {"status": "unknown"},
            },
        )
        report = coverage_for_window(Query(store), start, end)

    source = _source(report, "windows_security")
    assert source.status == "partial"
    assert any("audit-policy coverage is disabled or unknown" in reason for reason in source.reasons)
    assert any("command-line inclusion policy is disabled or unknown" in reason for reason in source.reasons)


def test_failed_collection_run_and_silent_interval_gap_are_not_covered() -> None:
    failed = _report(
        _sysmon_brackets(),
        runs=[("sysmon", BASE - timedelta(hours=1), BASE + timedelta(hours=1), "failed")],
    )
    failed_source = _source(failed, "sysmon")
    assert failed_source.status == "unknown"
    assert failed_source.failed_runs == 1

    gap = _report(
        _sysmon_brackets(),
        runs=[
            ("sysmon", BASE - timedelta(hours=2), BASE - timedelta(minutes=1), "success"),
            ("sysmon", BASE + timedelta(minutes=2), BASE + timedelta(hours=2), "success"),
        ],
    )
    gap_source = _source(gap, "sysmon")
    assert gap_source.status == "unknown"
    assert gap_source.successful_runs == 2
    assert any("do not provide a recording interval" in reason for reason in gap_source.reasons)


def test_coverage_lists_implemented_collection_sources() -> None:
    report = _report([])
    assert {item.source for item in report.sources} >= {
        "windows_wfp",
        "windows_services",
        "scheduled_tasks",
        "targeted_analysis",
    }


def test_zone_identifier_coverage_uses_latest_observed_scan_time() -> None:
    before = BASE - timedelta(hours=1)
    after = BASE + timedelta(hours=1)
    stale = [
        _event("z-old", "zone_identifier", "download_tag", before, {"observed_at_utc": before.isoformat()}),
        _event("z-new", "zone_identifier", "download_tag", after, {"observed_at_utc": (BASE + timedelta(seconds=10)).isoformat()}),
    ]
    stale_report = _source(_report(
        stale,
        runs=[("zone_identifier", before, after, "success")],
    ), "zone_identifier")
    assert stale_report.status == "partial"
    assert any("newest Zone.Identifier scan" in reason for reason in stale_report.reasons)

    fresh = [
        _event("z-old", "zone_identifier", "download_tag", before, {"observed_at_utc": before.isoformat()}),
        _event("z-new", "zone_identifier", "download_tag", after, {"observed_at_utc": after.isoformat()}),
    ]
    assert _source(_report(
        fresh,
        runs=[("zone_identifier", before, after, "success")],
    ), "zone_identifier").status == "covered"


def test_retention_bounds_and_event_limits_prevent_false_covered_status() -> None:
    events = [
        _event("old", "sysmon", "process_create", BASE - timedelta(hours=1)),
        _event("new", "sysmon", "process_create", BASE + timedelta(hours=1)),
    ]
    with SQLiteStore(":memory:") as store:
        store.add_many(events)
        store.record_collection_run(
            source="sysmon",
            collected_at=BASE,
            started_at=BASE,
            completed_at=BASE + timedelta(seconds=1),
            oldest_available=BASE - timedelta(hours=1),
            newest_available=BASE + timedelta(hours=1),
            recording_start=BASE - timedelta(hours=1),
            recording_end=BASE + timedelta(hours=1),
            config_hash="a" * 64,
            inserted=2,
            duplicates=0,
            source_metadata={
                "retention": {
                    "status": "known",
                    "oldest_record_id": 12,
                    "oldest_timestamp": (BASE + timedelta(seconds=30)).isoformat(),
                },
                "limit_reached": True,
                "sysmon_config": {"rule_coverage": {"groups": {}, "known_event_ids": [], "unknown_rule_groups": []}},
            },
        )
        report = coverage_for_window(Query(store), BASE, BASE + timedelta(minutes=1))
        metadata = Query(store).latest_source_metadata("sysmon")
    result = _source(report, "sysmon")
    assert result.status == "partial"
    assert any("oldest retained event-log record" in reason for reason in result.reasons)
    assert any("event limit" in reason for reason in result.reasons)
    assert metadata["limit_reached"] is True

