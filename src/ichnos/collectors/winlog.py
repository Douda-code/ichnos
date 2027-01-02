from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from ichnos.collectors.defender import _parse_defender_system_time
from ichnos.collectors.eventlog import (
    _event_record_id,
    _event_record_timestamp,
    _record_id_filter,
)
from ichnos.collectors.sysmon import ReadResult, _require, _split_event_xml
from ichnos.sanitize import bound_raw_evidence, clean_text
from ichnos.schema.event import Event
from ichnos.windows import system_tool_path

_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_T = f"{{{_NS}}}"
_LOG_CLEARED_NS = "http://manifests.microsoft.com/win/2004/08/windows/eventlog"
_CLEAR_TAG = f"{{{_LOG_CLEARED_NS}}}LogFileCleared"
_CHANNELS = (
    ("Security", 1102),
    ("System", 104),
)


def parse_winlog_xml(xml: str) -> Event | None:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"malformed Windows event XML: {exc}") from exc
    if root.tag != f"{_T}Event":
        raise ValueError("root element is not Event")

    system = root.find(f"{_T}System")
    if system is None:
        raise ValueError("missing System element")
    event_id_text = _require(system, "EventID", "System.EventID")
    try:
        event_id = int(event_id_text)
    except ValueError as exc:
        raise ValueError(f"invalid System.EventID: {event_id_text!r}") from exc
    if event_id not in {1102, 104}:
        return None

    computer = _require(system, "Computer", "System.Computer")
    record_id = _require(system, "EventRecordID", "System.EventRecordID")
    event_channel = _require(system, "Channel", "System.Channel")
    time_created = system.find(f"{_T}TimeCreated")
    system_time = time_created.get("SystemTime") if time_created is not None else None
    if not system_time:
        raise ValueError("missing TimeCreated/@SystemTime")
    try:
        timestamp = _parse_defender_system_time(system_time)
    except ValueError as exc:
        raise ValueError("invalid TimeCreated/@SystemTime") from exc

    user_data = root.find(f"{_T}UserData")
    if user_data is None:
        raise ValueError("missing UserData element")
    cleared = user_data.find(_CLEAR_TAG)
    if cleared is None:
        raise ValueError("missing UserData/LogFileCleared element")
    fields = {
        child.tag.rsplit("}", 1)[-1]: (child.text or "").strip()
        for child in cleared
    }

    security = system.find(f"{_T}Security")
    details: dict[str, str] = {"event_channel": clean_text(event_channel, 120)}
    cleared_channel = "Security" if event_id == 1102 else fields.get("Channel", "")
    _add_detail(details, "cleared_channel", cleared_channel)
    _add_detail(details, "actor_domain", fields.get("SubjectDomainName", ""))
    actor_sid = (
        fields.get("SubjectUserSid", "")
        if event_id == 1102
        else (security.get("UserID", "") if security is not None else "")
    )
    _add_detail(details, "actor_sid", actor_sid)
    _add_detail(details, "logon_id", fields.get("SubjectLogonId", ""))
    _add_detail(details, "client_pid", fields.get("ClientProcessId", ""))
    _add_detail(details, "client_process_start_key", fields.get("ClientProcessStartKey", ""))
    _add_detail(details, "backup_path", fields.get("BackupPath", ""))

    unique_time = re.sub(r"[^A-Za-z0-9]", "", system_time)
    user = fields.get("SubjectUserName", "") or None
    raw, raw_truncated = bound_raw_evidence(xml)
    if raw_truncated:
        details["raw_xml_truncated"] = "true"
    return Event(
        event_id=f"winlog:{clean_text(computer, 255)}:{event_channel[:120]}:{record_id}:{unique_time}",
        timestamp=timestamp,
        host=clean_text(computer, 255),
        source="windows_eventlog",
        source_event_id=event_id,
        category="log_cleared",
        user=clean_text(user, 255) if user else None,
        details=details,
        # Raw XML may contain account names and SIDs; never send it to an LLM or external service.
        raw=raw,
    )


def read_winlog_events(
    max_events: int = 500,
    encoding: str = "mbcs",
    bookmarks: dict[str, int] | None = None,
) -> ReadResult:
    events: list[Event] = []
    unsupported = 0
    malformed: list[str] = []
    channel_counts: dict[str, int] = {}
    channel_errors: list[str] = []
    observed_bookmarks: dict[str, int] = {}
    channel_read_through: dict[str, str] = {}
    channel_limits: dict[str, bool] = {}
    bookmarks = bookmarks or {}
    for channel, event_id in _CHANNELS:
        args = [
            system_tool_path("wevtutil"),
            "qe",
            channel,
            f"/q:{_record_id_filter(f'EventID={event_id}', bookmarks.get(channel, 0))}",
            "/f:xml",
            "/rd:false",
            f"/c:{max_events}",
        ]
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding=encoding,
                errors="replace",
                timeout=30,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired:
            error = f"{channel}: wevtutil timed out after 30 seconds"
            malformed.append(error)
            channel_errors.append(error)
            continue
        except OSError as exc:
            error = clean_text(f"{channel}: {str(exc).strip() or type(exc).__name__}", 200)
            malformed.append(error)
            channel_errors.append(error)
            continue
        if proc.returncode != 0:
            error = clean_text(
                f"{channel}: {proc.stderr.strip() or f'wevtutil exited {proc.returncode}'}",
                200,
            )
            malformed.append(error)
            channel_errors.append(error)
            continue

        chunks = _split_event_xml(proc.stdout)
        channel_counts[channel] = len(chunks)
        channel_limits[channel] = len(chunks) >= max_events
        bookmark = bookmarks.get(channel, 0)
        read_through: datetime | None = None
        for chunk in chunks:
            record_id = _event_record_id(chunk)
            try:
                parsed = parse_winlog_xml(chunk)
            except ValueError as exc:
                malformed.append(clean_text(str(exc), 200))
                break
            if record_id is not None:
                bookmark = record_id
            read_through = _event_record_timestamp(chunk) or read_through
            if parsed is None:
                unsupported += 1
                continue
            events.append(parsed)
        if bookmark > bookmarks.get(channel, 0):
            observed_bookmarks[channel] = bookmark
        if read_through is not None:
            channel_read_through[channel] = read_through.isoformat()
    return ReadResult(
        events=events,
        unsupported=unsupported,
        malformed=malformed,
        metadata={
            "channel_record_counts": channel_counts,
            "event_limit_per_channel": max_events,
            "limit_reached": any(count >= max_events for count in channel_counts.values()),
            "channel_limits": channel_limits,
            "channel_read_through": channel_read_through,
            "channel_errors": channel_errors,
            "bookmarks": observed_bookmarks,
        },
    )


def _add_detail(details: dict[str, str], key: str, value: str) -> None:
    if value:
        details[key] = clean_text(value, 1000)
