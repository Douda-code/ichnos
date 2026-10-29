from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from ichnos.collectors.defender import _parse_defender_system_time
from ichnos.collectors.sysmon import ReadResult, _require, _split_event_xml
from ichnos.schema.event import Event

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
    details: dict[str, str] = {"event_channel": event_channel}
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
    return Event(
        event_id=f"winlog:{computer}:{event_channel}:{record_id}:{unique_time}",
        timestamp=timestamp,
        host=computer,
        source="windows_eventlog",
        source_event_id=event_id,
        category="log_cleared",
        user=user,
        details=details,
        # Raw XML may contain account names and SIDs; never send it to an LLM or external service.
        raw=xml,
    )


def read_winlog_events(max_events: int = 500, encoding: str = "mbcs") -> ReadResult:
    events: list[Event] = []
    unsupported = 0
    malformed: list[str] = []
    for channel, event_id in _CHANNELS:
        args = [
            "wevtutil",
            "qe",
            channel,
            f"/q:*[System[(EventID={event_id})]]",
            "/f:xml",
            "/rd:true",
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
            malformed.append(f"{channel}: wevtutil timed out after 30 seconds")
            continue
        except OSError as exc:
            malformed.append(f"{channel}: {str(exc).strip() or type(exc).__name__}")
            continue
        if proc.returncode != 0:
            malformed.append(
                f"{channel}: {proc.stderr.strip() or f'wevtutil exited {proc.returncode}'}"
            )
            continue

        for chunk in _split_event_xml(proc.stdout):
            try:
                parsed = parse_winlog_xml(chunk)
            except ValueError as exc:
                malformed.append(str(exc))
                continue
            if parsed is None:
                unsupported += 1
                continue
            events.append(parsed)
    return ReadResult(events=events, unsupported=unsupported, malformed=malformed)


def _add_detail(details: dict[str, str], key: str, value: str) -> None:
    if value:
        details[key] = value
