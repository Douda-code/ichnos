from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from ichnos.collectors.sysmon import ReadResult, _require, _split_event_xml
from ichnos.sanitize import bound_raw_evidence, clean_text, strip_url_secrets
from ichnos.schema.event import Event
from ichnos.windows import system_tool_path

_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_T = f"{{{_NS}}}"
_CATEGORY = {
    1116: "defender_detection",
    1117: "defender_action",
    5007: "defender_config_change",
}
_DETAIL_MAP = {
    "detection_id": "Detection ID",
    "detection_time": "Detection Time",
    "threat_id": "Threat ID",
    "threat_name": "Threat Name",
    "severity": "Severity Name",
    "category": "Category Name",
    "detection_source": "Source Name",
    "origin": "Origin Name",
    "detection_type": "Type Name",
    "action": "Action Name",
    "status_code": "Status Code",
    "state": "State",
    "error_code": "Error Code",
    "error_description": "Error Description",
    "additional_actions": "Additional Actions String",
    "remediation_user": "Remediation User",
    "intel_version": "Security intelligence Version",
    "engine_version": "Engine Version",
}


def parse_defender_xml(xml: str) -> Event | None:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"malformed Defender XML: {exc}") from exc
    if root.tag != f"{_T}Event":
        raise ValueError("root element is not Event")

    system = root.find(f"{_T}System")
    if system is None:
        raise ValueError("missing System element")

    event_id_text = _require(system, "EventID", "System.EventID")
    computer = _require(system, "Computer", "System.Computer")
    record_id_text = _require(system, "EventRecordID", "System.EventRecordID")
    try:
        event_id = int(event_id_text)
    except ValueError as exc:
        raise ValueError(f"invalid System.EventID: {event_id_text!r}") from exc
    try:
        record_id = int(record_id_text)
    except ValueError as exc:
        raise ValueError(f"invalid System.EventRecordID: {record_id_text!r}") from exc

    category = _CATEGORY.get(event_id)
    if category is None:
        return None

    time_created = system.find(f"{_T}TimeCreated")
    if time_created is None:
        raise ValueError("missing TimeCreated element")
    system_time = time_created.get("SystemTime")
    if not system_time:
        raise ValueError("missing TimeCreated/@SystemTime")
    unique_time = re.sub(r"[^A-Za-z0-9]", "", system_time)
    timestamp = _parse_defender_system_time(system_time)

    fields = _event_data_fields(root)
    details: dict[str, str] = {}
    for key, field_name in _DETAIL_MAP.items():
        value = fields.get(field_name, "").strip()
        if value:
            details[key] = clean_text(value, 1000)

    user = fields.get("Detection User", "").strip() or None
    pid, path_details = _parse_path_details(fields.get("Path", ""))
    details.update(path_details)

    if event_id == 5007:
        # We intentionally ignore the Windows security UserID here. Defender's service
        # account is the actor for config changes, not the admin or analyst who made the
        # registry value change, so it would misattribute the event.
        user = None
        pid = None
        details = {}
        for key, value in _parse_5007_details(fields).items():
            details[key] = clean_text(value, 1000)
        raw, raw_truncated = bound_raw_evidence(xml)
        if raw_truncated:
            details["raw_xml_truncated"] = "true"
        return Event(
            event_id=f"defender:{clean_text(computer, 255)}:{record_id}:{unique_time}",
            timestamp=timestamp,
            host=clean_text(computer, 255),
            source="defender",
            source_event_id=event_id,
            category="defender_config_change",
            pid=None,
            image=None,
            process_guid=None,
            user=None,
            details=details,
            raw=raw,
        )

    raw, raw_truncated = bound_raw_evidence(xml)
    if raw_truncated:
        details["raw_xml_truncated"] = "true"
    return Event(
        event_id=f"defender:{clean_text(computer, 255)}:{record_id}:{unique_time}",
        timestamp=timestamp,
        host=clean_text(computer, 255),
        source="defender",
        source_event_id=event_id,
        category=category,
        pid=pid,
        image=None,
        process_guid=None,
        user=clean_text(user, 255) if user else None,
        details=details,
        # Raw XML may include secrets and local evidence; never send it to an external service or an LLM.
        raw=raw,
    )


def read_defender_events(
    max_events: int = 1000,
    encoding: str = "mbcs",
    after_record_id: int = 0,
) -> ReadResult:
    from ichnos.collectors.eventlog import (
        _event_record_id,
        _event_record_timestamp,
        _record_id_filter,
    )

    try:
        proc = subprocess.run(
            [
                system_tool_path("wevtutil"),
                "qe",
                "Microsoft-Windows-Windows Defender/Operational",
                f"/q:{_record_id_filter(None, after_record_id)}",
                "/f:xml",
                f"/c:{max_events}",
                "/rd:false",
            ],
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=30,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise OSError("wevtutil timed out after 30 seconds") from exc
    if proc.returncode != 0:
        raise OSError(proc.stderr.strip() or f"wevtutil exited {proc.returncode}")

    events: list[Event] = []
    unsupported = 0
    malformed: list[str] = []
    chunks = _split_event_xml(proc.stdout)
    bookmark = after_record_id
    read_through: datetime | None = None
    for chunk in chunks:
        record_id = _event_record_id(chunk)
        try:
            parsed = parse_defender_xml(chunk)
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
    return ReadResult(
        events=events,
        unsupported=unsupported,
        malformed=malformed,
        metadata={
            "queried_record_count": len(chunks),
            "event_limit": max_events,
            "limit_reached": len(chunks) >= max_events,
            "read_through": read_through.isoformat() if read_through else None,
            "bookmarks": (
                {"Microsoft-Windows-Windows Defender/Operational": bookmark}
                if bookmark > after_record_id
                else {}
            ),
        },
    )


def _event_data_fields(root: ET.Element) -> dict[str, str]:
    block = root.find(f"{_T}EventData")
    if block is None:
        raise ValueError("missing EventData element")
    out: dict[str, str] = {}
    for node in block.findall(f"{_T}Data"):
        name = node.get("Name")
        if not name:
            continue
        out[name] = (node.text or "").strip()
    return out


def _parse_defender_system_time(text: str) -> datetime:
    value = text.strip()
    if value.endswith("Z"):
        value = value[:-1]
    if "." in value:
        base, fraction = value.rsplit(".", 1)
        if len(fraction) > 6:
            # strptime accepts at most six fractional digits for %f. Truncate to six
            # digits so the timestamp stays parseable while keeping UTC semantics.
            value = f"{base}.{fraction[:6]}"
    else:
        value = value
    if "T" in value:
        try:
            dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f")
        except ValueError:
            dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
    else:
        dt = datetime.strptime(value, "%Y-%m-%d %H:%M:%S.%f")
    return dt.replace(tzinfo=timezone.utc)


def _parse_path_details(path_text: str) -> tuple[int | None, dict[str, str]]:
    pid: int | None = None
    details: dict[str, str] = {}
    if not path_text.strip():
        return pid, details

    items = [item.strip() for item in path_text.split(";") if item.strip()]
    if not items:
        cleaned, _ = strip_url_secrets(path_text)
        return pid, {"path": cleaned[:500]}

    matched = False
    for item in items:
        if item.startswith("file:_"):
            file_path = item[len("file:_") :].strip()
            if file_path:
                details["file_path"] = file_path
                matched = True
        elif item.startswith("webfile:_"):
            payload = item[len("webfile:_") :].strip()
            web_parts = [part.strip() for part in payload.split("|") if part.strip()]
            if web_parts:
                matched = True
                file_path = web_parts[0]
                if file_path:
                    details["file_path"] = file_path
                if len(web_parts) > 1:
                    url_value = web_parts[1]
                    clean_url, stripped = strip_url_secrets(url_value)
                    details["source_url"] = clean_url
                    if stripped:
                        details["source_url_query_stripped"] = "true"
                token_parts: list[str] = []
                for part in web_parts[2:]:
                    token_parts.extend(part.split(","))
                for token in token_parts:
                    token = token.strip()
                    if token.startswith("pid:"):
                        try:
                            pid = int(token[4:])
                        except ValueError:
                            pid = None
                    elif token.startswith("ProcessStart:"):
                        value = token[len("ProcessStart:") :]
                        proc_start = _parse_filetime(value)
                        if proc_start is not None:
                            details["process_start_utc"] = proc_start

    if matched:
        return pid, details
    cleaned_fallback = path_text.split("?", 1)[0].split("#", 1)[0]
    return pid, {"path": cleaned_fallback[:500]}


def _parse_filetime(raw_value: str) -> str | None:
    value = raw_value.strip()
    if not value:
        return None
    try:
        ticks = int(value)
    except ValueError:
        return None
    if ticks < 0:
        return None
    try:
        # FILETIME is a count of 100 ns ticks since 1601-01-01 UTC. Converting it to a
        # datetime lets us correlate detections with the matching Sysmon process_create
        # event by (pid, process start time).
        dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks / 10.0)
    except OverflowError:
        return None
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_5007_details(fields: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    old_value = fields.get("Old Value", "").strip()
    new_value = fields.get("New Value", "").strip()

    if old_value:
        old_value, old_truncated = _cap_detail(old_value)
        out["old_value"] = old_value
        if old_truncated:
            out["value_truncated"] = "true"
        old_key, old_val = _split_setting_value(old_value)
        if old_key is not None:
            out["old_setting"] = old_key
            out["old_setting_value"] = old_val

    if new_value:
        new_value, new_truncated = _cap_detail(new_value)
        out["new_value"] = new_value
        if new_truncated:
            out["value_truncated"] = "true"
        new_key, new_val = _split_setting_value(new_value)
        if new_key is not None:
            out["setting"] = new_key
            out["setting_value"] = new_val

    return out


def _cap_detail(value: str) -> tuple[str, bool]:
    if len(value) <= 1000:
        return value, False
    return value[:1000], True


def _split_setting_value(value: str) -> tuple[str | None, str | None]:
    sep = " = "
    idx = value.rfind(sep)
    if idx <= 0 or idx == len(value) - len(sep):
        return None, None
    left = value[:idx].strip()
    right = value[idx + len(sep) :].strip()
    if not left or not right:
        return None, None
    return left, right
