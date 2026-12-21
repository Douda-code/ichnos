from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from ichnos.query.api import Query
from ichnos.schema.event import Event

CoverageStatus = Literal["covered", "partial", "unknown"]

_CATEGORY_NOTES = (
    "Sysmon records network, file, registry, stream and termination events only when a configuration rule matches; no event means no rule matched.",
    "Process starts and DNS lookups are recorded except for excluded programs; browsers may resolve names themselves, so their lookups are not visible.",
    "Event logs are circular; older evidence may no longer exist.",
)
_SOURCES = ("sysmon", "defender", "windows_eventlog", "zone_identifier")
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
    """Describe recorder coverage for a UTC time window.

    A source is ``unknown`` if it has no stored events or the whole requested window
    is outside its stored time range widened by ``margin_seconds``. It is ``partial``
    when the window reaches beyond the oldest/newest stored event, when recorder-state
    events (restart, drops/errors, or a relevant log clear) fall in or near the window,
    or when the newest stored Zone.Identifier observation predates the window end.
    Otherwise it is ``covered``. These statuses describe recorder coverage only;
    they say nothing about what event content means.
    """
    margin = max(0.0, margin_seconds)
    expanded_start = start - timedelta(seconds=margin)
    expanded_end = end + timedelta(seconds=margin)
    window_events = query.events_in_window(start, end)
    nearby_events = query.events_in_window(expanded_start, expanded_end)
    all_window_events_by_source = {
        source: tuple(event for event in window_events if event.source == source)
        for source in _SOURCES
    }

    reports: list[SourceCoverage] = []
    for source in _SOURCES:
        # These bounds describe ingested evidence; the actual log may retain older
        # records that have not yet been collected into this store.
        oldest, newest = query.event_time_bounds(source)
        source_events = all_window_events_by_source[source]
        interests: list[Event] = []
        reasons: list[str] = []
        source_nearby = [event for event in nearby_events if event.source == source]

        if source == "sysmon":
            interests.extend(
                event for event in source_nearby
                if event.category == "sensor_state"
                and (event.details.get("state") or "").strip().casefold() == "started"
            )
            interests.extend(
                event for event in source_nearby
                if event.category == "sensor_health"
            )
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

        if oldest is None or newest is None:
            status: CoverageStatus = "unknown"
            reasons.insert(0, f"No stored events are available for {source}.")
        elif end <= oldest - timedelta(seconds=margin) or start >= newest + timedelta(seconds=margin):
            status = "unknown"
            reasons.insert(
                0,
                f"The requested window is outside the stored {source} event range ({_format_time(oldest)} to {_format_time(newest)}), with the configured margin.",
            )
        else:
            if start < oldest:
                reasons.append(
                    f"The window starts before the oldest stored {source} event at {_format_time(oldest)}."
                )
            elif start <= oldest < end:
                reasons.append(
                    f"The window includes the oldest stored {source} event at {_format_time(oldest)}."
                )
            if end > newest:
                reasons.append(
                    f"The window ends after the newest stored {source} event at {_format_time(newest)}."
                )
            elif start <= newest < end:
                reasons.append(
                    f"The window includes the newest stored {source} event at {_format_time(newest)}."
                )
            if source == "zone_identifier":
                newest_scan = query.latest_detail_timestamp(source, "observed_at_utc")
                if newest_scan is not None and newest_scan < end:
                    reasons.append(
                        f"The newest Zone.Identifier scan was at {_format_time(newest_scan)}, before the window ended."
                    )

        config_hash = query.latest_config_hash(source)
        runs = query.collection_runs(source, limit=10)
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

        if oldest is not None and newest is not None and not (
            end <= oldest - timedelta(seconds=margin) or start >= newest + timedelta(seconds=margin)
        ):
            status = "partial" if reasons else "covered"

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
            )
        )

    return CoverageReport(
        start=start,
        end=end,
        sources=tuple(reports),
        category_notes=_CATEGORY_NOTES,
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
