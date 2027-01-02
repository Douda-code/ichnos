from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from ichnos.query.api import Query
from ichnos.schema.event import Event

CoverageStatus = Literal["covered", "partial", "unknown"]

_CATEGORY_NOTES = (
    "Collection intervals show what a successful collector read; event timestamps alone do not establish collection coverage.",
    "Sysmon records network, file, registry, stream and termination events only when a configuration rule matches; no event means no rule matched.",
    "Event logs are circular; older evidence may no longer exist.",
)
_SOURCES = (
    "sysmon",
    "defender",
    "windows_eventlog",
    "zone_identifier",
    "windows_wfp",
    "windows_services",
    "scheduled_tasks",
    "targeted_analysis",
    "chromium_history",
    "powershell_operational",
    "windows_security",
    "windows_system",
)
_EVENT_LOG_SOURCES = {
    "sysmon",
    "defender",
    "windows_eventlog",
    "powershell_operational",
    "windows_security",
    "windows_system",
}
_WINDOWS_CLEAR_CHANNELS = {"security", "system", "application"}


@dataclass(frozen=True)
class SourceCoverage:
    source: str
    events_in_window: int
    oldest_stored: datetime | None
    newest_stored: datetime | None
    status: CoverageStatus
    reasons: tuple[str, ...]
    config_hash: str | None
    events_of_interest: tuple[Event, ...]
    successful_runs: int
    failed_runs: int
    last_successful_run: datetime | None
    recording_intervals: tuple[tuple[datetime, datetime], ...]
    source_metadata: dict[str, object]


@dataclass(frozen=True)
class CoverageReport:
    start: datetime
    end: datetime
    sources: tuple[SourceCoverage, ...]
    category_notes: tuple[str, ...]


def coverage_for_window(
    query: Query,
    start: datetime,
    end: datetime,
    margin_seconds: float = 300.0,
) -> CoverageReport:
    """Describe source coverage using successful collection runs and their intervals.

    Stored events can bracket a window without proving that the source was collected.
    A source is covered only when successful collection intervals span the whole
    requested window and no failed run or recorder-gap evidence interrupts it.
    """
    query.require_integrity()
    margin = max(0.0, margin_seconds)
    expanded_start = start - timedelta(seconds=margin)
    expanded_end = end + timedelta(seconds=margin)
    window_events = query.events_in_window(start, end)
    nearby_events = query.events_in_window(expanded_start, expanded_end)

    reports: list[SourceCoverage] = []
    for source in _SOURCES:
        oldest, newest = query.event_time_bounds(source)
        source_events = tuple(event for event in window_events if event.source == source)
        interests: list[Event] = []
        reasons: list[str] = []
        source_nearby = [event for event in nearby_events if event.source == source]

        if source == "sysmon":
            interests.extend(
                event for event in source_nearby
                if event.category == "sensor_state"
                and (event.details.get("state") or "").strip().casefold() == "started"
            )
            interests.extend(event for event in source_nearby if event.category == "sensor_health")
            interests.extend(
                event for event in nearby_events
                if event.category == "log_cleared"
                and "sysmon" in (event.details.get("cleared_channel") or "").casefold()
            )
        elif source == "defender":
            interests.extend(
                event for event in nearby_events
                if event.category == "log_cleared"
                and "defender" in (event.details.get("cleared_channel") or "").casefold()
            )
        elif source == "windows_eventlog":
            interests.extend(
                event for event in source_nearby
                if event.category == "log_cleared"
                and (event.details.get("cleared_channel") or "").casefold()
                in _WINDOWS_CLEAR_CHANNELS
            )

        interests = _unique_events(interests)
        for event in interests:
            event_time = _format_time(event.timestamp)
            if source == "sysmon" and event.category == "sensor_state":
                reasons.append(f"Sysmon service started at {event_time}.")
            elif source == "sysmon" and event.category == "sensor_health":
                error_id = event.details.get("sysmon_error_id") or "unknown"
                if error_id == "QUEUE":
                    reasons.append(f"Sysmon reported dropped events (QUEUE) at {event_time}.")
                else:
                    reasons.append(f"Sysmon reported a sensor error ({error_id}) at {event_time}.")
            elif event.category == "log_cleared":
                cleared_channel = event.details.get("cleared_channel") or "an event log"
                reasons.append(f"The {cleared_channel} event log was cleared at {event_time}.")

        runs = query.collection_runs(source, limit=500)
        successful = [run for run in runs if run.get("status") == "success"]
        failed = [run for run in runs if run.get("status") == "failed"]
        intervals = tuple(
            sorted(
                (
                    (run["recording_start"], run["recording_end"])
                    for run in successful
                    if isinstance(run.get("recording_start"), datetime)
                    and isinstance(run.get("recording_end"), datetime)
                    and run["recording_start"] <= run["recording_end"]
                ),
                key=lambda interval: interval[0],
            )
        )
        last_successful_run = max(
            (run["completed_at"] for run in successful if isinstance(run.get("completed_at"), datetime)),
            default=None,
        )
        latest_metadata = (
            runs[0].get("source_metadata", {})
            if runs and isinstance(runs[0].get("source_metadata"), dict)
            else {}
        )

        interval_covers_window = _intervals_cover(intervals, start, end)
        interval_overlaps_window = any(left < end and right >= start for left, right in intervals)
        failed_run_near_window = any(
            _run_time_overlaps(run, expanded_start, expanded_end) for run in failed
        )

        if interval_covers_window:
            status: CoverageStatus = "covered"
        elif interval_overlaps_window:
            status = "partial"
        else:
            status = "unknown"

        if not successful:
            reasons.insert(0, f"No successful collection run is recorded for {source}.")
        elif interval_covers_window:
            reasons.insert(0, f"A successful {source} collection interval spans the requested window.")
        elif interval_overlaps_window:
            first_start = min(interval[0] for interval in intervals)
            last_end = max(interval[1] for interval in intervals)
            reasons.insert(
                0,
                f"Successful {source} recording intervals range from {_format_time(first_start)} "
                f"to {_format_time(last_end)} and cover only part of the requested window.",
            )
        else:
            reasons.insert(0, f"Successful {source} runs do not provide a recording interval for the requested window.")

        if failed:
            reasons.append(f"{len(failed)} failed {source} collection run(s) are recorded.")
            for run in failed:
                errors = run.get("errors")
                if isinstance(errors, list):
                    for error in errors[:3]:
                        reasons.append(f"Collection error: {str(error)[:200]}")
        if failed_run_near_window and status == "covered":
            status = "partial"
            reasons.append(f"A failed {source} collection run occurred in or near the requested window.")
        elif failed_run_near_window and status == "unknown":
            reasons.append(f"A failed {source} collection run occurred in or near the requested window.")

        if not runs and oldest is not None and newest is not None:
            reasons.append(
                f"Stored {source} events range from {_format_time(oldest)} to {_format_time(newest)}, "
                "but event timestamps alone do not prove a successful collection."
            )

        if source in _EVENT_LOG_SOURCES:
            if isinstance(latest_metadata, dict) and latest_metadata.get("limit_reached") is True:
                reasons.append(
                    "The collector reached its configured event limit; older matching records may be omitted. "
                    "Run `ichnos run` again to continue from saved per-channel bookmarks, and repeat until "
                    "the limit is no longer reached."
                )
                status = "partial"
            diagnostics = (
                latest_metadata.get("collection_diagnostics")
                if isinstance(latest_metadata, dict)
                else None
            )
            if isinstance(diagnostics, dict):
                unsupported = diagnostics.get("unsupported_records", 0)
                malformed = diagnostics.get("malformed_records", 0)
                if isinstance(unsupported, int) and unsupported > 0:
                    reasons.append(
                        f"The latest collection skipped {unsupported} unsupported record(s); "
                        "the parser could not account for their contents."
                    )
                    status = "partial"
                if isinstance(malformed, int) and malformed > 0:
                    reasons.append(
                        f"The latest collection encountered {malformed} malformed record(s); "
                        "the affected source interval is not treated as complete."
                    )
                    status = "partial"
            retention = latest_metadata.get("retention") if isinstance(latest_metadata, dict) else None
            retention_records = retention if isinstance(retention, list) else [retention]
            channel_results = [item for item in retention_records if isinstance(item, dict)]
            if not channel_results or any(
                item.get("status") not in {"known", "empty"}
                for item in channel_results
            ):
                reasons.append("The actual oldest retained event-log record is unknown or unavailable.")
                if status == "covered":
                    status = "partial"
            else:
                if all(item.get("status") == "empty" for item in channel_results):
                    reasons.append("The event-log retention query found no retained records.")
                oldest_retained = min(
                    (
                        _parse_metadata_time(item.get("oldest_timestamp"))
                        for item in channel_results
                        if item.get("oldest_timestamp")
                    ),
                    default=None,
                )
                if oldest_retained is None and not all(
                    item.get("status") == "empty" for item in channel_results
                ):
                    reasons.append("The actual oldest retained event-log timestamp is unavailable.")
                    if status == "covered":
                        status = "partial"
                elif oldest_retained is not None and oldest_retained > start:
                    reasons.append(
                        f"The oldest retained event-log record is {_format_time(oldest_retained)}, after the requested window began."
                    )
                    if status != "unknown":
                        status = "partial"
                for channel_result in channel_results:
                    if channel_result.get("error"):
                        reasons.append(
                            "Event-log retention query failed: "
                            + str(channel_result.get("error"))[:200]
                        )

        if source == "windows_security" and isinstance(latest_metadata, dict):
            policies = latest_metadata.get("audit_policy")
            event_policy = latest_metadata.get("event_policy")
            if isinstance(policies, dict) and isinstance(event_policy, dict):
                incomplete: list[str] = []
                for event_id, policy_name in event_policy.items():
                    policy = policies.get(str(policy_name))
                    required_flag = "failure_enabled" if str(event_id) == "4625" else "success_enabled"
                    if not isinstance(policy, dict) or policy.get(required_flag) is not True:
                        incomplete.append(f"{event_id}/{policy_name}")
                if incomplete:
                    reasons.append(
                        "Security audit-policy coverage is disabled or unknown for "
                        + ", ".join(incomplete)
                        + "; existing records were still queried."
                    )
                    if status == "covered":
                        status = "partial"
            else:
                reasons.append(
                    "Security audit-policy state is unknown; queried records do not prove "
                    "that all relevant event classes were being logged."
                )
                if status == "covered":
                    status = "partial"
            command_line_policy = latest_metadata.get("command_line_audit_policy")
            if not isinstance(command_line_policy, dict) or command_line_policy.get("enabled") is not True:
                reasons.append("Security 4688 command-line inclusion policy is disabled or unknown; process records may omit command text.")
                if status == "covered":
                    status = "partial"

        if source == "powershell_operational" and isinstance(latest_metadata, dict):
            if latest_metadata.get("coverage_note"):
                reasons.append(str(latest_metadata["coverage_note"]))
                if status == "covered":
                    status = "partial"
            script_policy = latest_metadata.get("script_block_audit_policy")
            if not isinstance(script_policy, dict) or script_policy.get("enabled") is not True:
                reasons.append("PowerShell Script Block Logging policy is disabled or unknown; absence of 4104 records is not evidence of no script activity.")
                if status == "covered":
                    status = "partial"

        if source == "sysmon" and isinstance(latest_metadata, dict):
            config = latest_metadata.get("sysmon_config")
            if not isinstance(config, dict) or not isinstance(config.get("rule_coverage"), dict):
                reasons.append("Active Sysmon event-rule coverage is unknown; a config identity/hash alone does not identify enabled event classes.")
                if status == "covered":
                    status = "partial"
            else:
                coverage_summary = config["rule_coverage"]
                known = coverage_summary.get("known_event_ids", [])
                unknown = coverage_summary.get("unknown_rule_groups", [])
                known_count = len(known) if isinstance(known, (list, tuple)) else 0
                unknown_count = len(unknown) if isinstance(unknown, (list, tuple)) else 0
                reasons.append(
                    f"Sysmon config hash identifies a configuration, while {known_count} event IDs have known rule-group mappings and {unknown_count} groups are unmapped; rule filters remain conditional."
                )
                if status == "covered" and (
                    known_count == 0
                    or not isinstance(unknown, (list, tuple))
                    or unknown_count > 0
                ):
                    status = "partial"

        if source == "sysmon" and status == "covered" and interests:
            status = "partial"
        if source == "zone_identifier" and status == "covered":
            newest_scan = query.latest_detail_timestamp(source, "observed_at_utc")
            if newest_scan is not None and newest_scan < end:
                status = "partial"
                reasons.append(
                    f"The newest Zone.Identifier scan was at {_format_time(newest_scan)}, before the window ended."
                )

        config_hash = query.latest_config_hash(source)
        distinct_hashes = list(
            dict.fromkeys(
                str(run["config_hash"])
                for run in reversed(runs)
                if run.get("config_hash")
            )
        )
        if len(distinct_hashes) > 1:
            reasons.append(
                f"{source} configuration hash changed across collection runs "
                f"({distinct_hashes[0][:12]} -> {distinct_hashes[-1][:12]})."
            )
            if status == "covered":
                status = "partial"

        reports.append(
            SourceCoverage(
                source=source,
                events_in_window=len(source_events),
                oldest_stored=oldest,
                newest_stored=newest,
                status=status,
                reasons=tuple(dict.fromkeys(reasons)),
                config_hash=config_hash,
                events_of_interest=tuple(
                    sorted(interests, key=lambda event: (event.timestamp, event.event_id))
                ),
                successful_runs=len(successful),
                failed_runs=len(failed),
                last_successful_run=last_successful_run,
                recording_intervals=intervals,
                source_metadata=latest_metadata if isinstance(latest_metadata, dict) else {},
            )
        )

    return CoverageReport(
        start=start,
        end=end,
        sources=tuple(reports),
        category_notes=_CATEGORY_NOTES,
    )


def _intervals_cover(
    intervals: tuple[tuple[datetime, datetime], ...],
    start: datetime,
    end: datetime,
) -> bool:
    cursor = start
    for interval_start, interval_end in intervals:
        if interval_start > cursor:
            return False
        if interval_end >= cursor:
            cursor = interval_end
        if cursor >= end:
            return True
    return False


def _run_time_overlaps(run: dict[str, object], start: datetime, end: datetime) -> bool:
    run_start = run.get("started_at")
    run_end = run.get("completed_at")
    return (
        isinstance(run_start, datetime)
        and isinstance(run_end, datetime)
        and run_start < end
        and run_end >= start
    )


def coverage_caveats(report: CoverageReport) -> tuple[str, ...]:
    caveats = [
        f"Coverage for {source.source} is {source.status}: {' '.join(source.reasons)}"
        for source in report.sources
        if source.status != "covered"
    ]
    caveats.extend(report.category_notes)
    return tuple(caveats)


def _unique_events(events: list[Event]) -> list[Event]:
    seen: set[str] = set()
    result: list[Event] = []
    for event in events:
        if event.event_id not in seen:
            seen.add(event.event_id)
            result.append(event)
    return result


def _format_time(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_metadata_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        return None
    return parsed
