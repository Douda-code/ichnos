from __future__ import annotations

import csv
import io
import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from ichnos.collectors.eventlog import (
    _event_record_id,
    _event_record_timestamp,
    _record_id_filter,
    read_oldest_channel_record,
)
from ichnos.collectors.sysmon import ReadResult, _T, _require, _split_event_xml
from ichnos.sanitize import bound_raw_evidence, clean_text, normalize_image
from ichnos.schema.event import Event
from ichnos.windows import system_tool_path

_SECURITY_POLICIES = {
    "Logon": "{0CCE9215-69AE-11D9-BED3-505054503030}",
    "Process Creation": "{0CCE922B-69AE-11D9-BED3-505054503030}",
    "System Extension": "{0CCE9211-69AE-11D9-BED3-505054503030}",
    "Other Object Access Events": "{0CCE9227-69AE-11D9-BED3-505054503030}",
    "User Account Management": "{0CCE9235-69AE-11D9-BED3-505054503030}",
    "Security Group Management": "{0CCE9237-69AE-11D9-BED3-505054503030}",
}
_SECURITY_CATEGORIES = {
    4624: "security_logon",
    4625: "security_logon_failure",
    4688: "security_process_create",
    4697: "security_service_install",
    4698: "security_task_create",
    4720: "security_account_create",
    4732: "security_group_member_add",
}
_SECURITY_POLICY_BY_EVENT = {
    4624: "Logon",
    4625: "Logon",
    4688: "Process Creation",
    4697: "System Extension",
    4698: "Other Object Access Events",
    4720: "User Account Management",
    4732: "Security Group Management",
}
_FIELD_MAP = {
    "4624": ("TargetUserName", "TargetDomainName", "TargetUserSid", "LogonType", "IpAddress", "IpPort", "WorkstationName", "ProcessId", "ProcessName", "AuthenticationPackageName", "LogonId"),
    "4625": ("TargetUserName", "TargetDomainName", "TargetUserSid", "LogonType", "IpAddress", "IpPort", "WorkstationName", "ProcessId", "ProcessName", "Status", "SubStatus", "FailureReason"),
    "4688": ("NewProcessId", "NewProcessName", "ProcessId", "CommandLine", "CreatorProcessName", "SubjectUserName", "SubjectDomainName", "TargetUserName", "TargetDomainName"),
    "4697": ("ServiceName", "ServiceFileName", "ServiceType", "ServiceStartType", "ServiceAccount", "SubjectUserName", "SubjectDomainName"),
    "4698": ("TaskName", "SubjectUserName", "SubjectDomainName", "ClientProcessId", "ClientProcessStartKey"),
    "4720": ("TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserName", "SubjectDomainName"),
    "4732": ("MemberName", "MemberSid", "TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserName", "SubjectDomainName"),
    "7045": ("ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName"),
    "4104": ("ScriptBlockText", "ScriptBlockId", "Path", "MessageNumber", "MessageTotal"),
}
_FIELD_NAMES = {
    "ScriptBlockText": "script_text",
    "ScriptBlockId": "script_block_id",
    "Path": "script_path",
    "MessageNumber": "message_number",
    "MessageTotal": "message_total",
}
_MAX_SCRIPT_TEXT = 8000
_MAX_DETAIL = 1000
_MAX_RAW_XML = 65536


def parse_powershell_xml(xml: str) -> Event | None:
    return _parse_event(xml, expected_channel="Microsoft-Windows-PowerShell/Operational", source="powershell_operational")


def parse_security_system_xml(xml: str) -> Event | None:
    return _parse_event(xml, expected_channel=None, source=None)


def _parse_event(xml: str, *, expected_channel: str | None, source: str | None) -> Event | None:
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
        raise ValueError("invalid System.EventID") from exc
    channel = _require(system, "Channel", "System.Channel")
    if expected_channel and channel.casefold() != expected_channel.casefold():
        return None
    if event_id == 4104 and channel.casefold() == "microsoft-windows-powershell/operational":
        source = "powershell_operational"
        category = "powershell_script_block"
    elif event_id in _SECURITY_CATEGORIES and channel.casefold() == "security":
        source = "windows_security"
        category = _SECURITY_CATEGORIES[event_id]
    elif event_id == 7045 and channel.casefold() == "system":
        source = "windows_system"
        category = "system_service_install"
    else:
        return None

    host = _require(system, "Computer", "System.Computer")
    record_id = _require(system, "EventRecordID", "System.EventRecordID")
    time_node = system.find(f"{_T}TimeCreated")
    system_time = time_node.get("SystemTime") if time_node is not None else None
    if not system_time:
        raise ValueError("missing TimeCreated/@SystemTime")
    try:
        timestamp = _parse_time(system_time)
    except ValueError as exc:
        raise ValueError("invalid TimeCreated/@SystemTime") from exc

    fields = _event_data(root)
    details: dict[str, str] = {"event_channel": channel[:120]}
    if event_id == 4104:
        text = fields.get("ScriptBlockText", "")
        if text:
            details["script_text_truncated"] = "true" if len(text) > _MAX_SCRIPT_TEXT else "false"
            details["script_text_length"] = str(len(text))
        for field_name in _FIELD_MAP["4104"][1:]:
            value = fields.get(field_name, "")
            if value:
                details[_FIELD_NAMES[field_name]] = clean_text(value, 300)
        execution = system.find(f"{_T}Execution")
        pid = _to_int(execution.get("ProcessID") if execution is not None else None)
        image = None
        command_line = clean_text(text, _MAX_SCRIPT_TEXT) if text else None
        user = _security_user(system)
    elif event_id == 4688:
        for field_name in _FIELD_MAP["4688"]:
            value = fields.get(field_name, "")
            if value:
                key = "command_line" if field_name == "CommandLine" else field_name.casefold()
                details[key] = clean_text(value, _MAX_SCRIPT_TEXT if field_name == "CommandLine" else _MAX_DETAIL)
        pid = _to_int(fields.get("NewProcessId"))
        image = normalize_image(fields.get("NewProcessName"))
        command_line = details.get("command_line")
        user = _first(fields, "TargetUserName", "SubjectUserName") or _security_user(system)
    else:
        allowed_fields = _FIELD_MAP[str(event_id)]
        for field_name in allowed_fields:
            value = fields.get(field_name, "")
            if value:
                details[field_name.casefold()] = clean_text(value, _MAX_DETAIL)
        pid = _to_int(fields.get("ProcessId") or fields.get("ClientProcessId"))
        image = normalize_image(fields.get("ProcessName") or fields.get("ImagePath"))
        command_line = None
        user = _first(fields, "TargetUserName", "MemberName", "SubjectUserName", "ServiceAccount", "AccountName") or _security_user(system)
    if event_id == 4624 or event_id == 4625:
        details["logon_outcome"] = "success" if event_id == 4624 else "failure"

    unique_time = re.sub(r"[^A-Za-z0-9]", "", system_time)
    raw = xml[:_MAX_RAW_XML]
    if len(xml) > _MAX_RAW_XML:
        details["raw_xml_truncated"] = "true"
    return Event(
        event_id=f"{source}:{clean_text(host, 255)}:{channel[:120]}:{record_id}:{unique_time}",
        timestamp=timestamp,
        host=clean_text(host, 255),
        source=source or "windows_security",
        source_event_id=event_id,
        category=category,
        pid=pid,
        image=image,
        command_line=command_line,
        user=clean_text(user, 255) if user else None,
        details=details,
        raw=raw,
    )


def read_powershell_events(
    max_events: int = 500,
    encoding: str = "mbcs",
    after_record_id: int = 0,
) -> ReadResult:
    return _read_channel(
        "Microsoft-Windows-PowerShell/Operational",
        "4104",
        max_events=max_events,
        encoding=encoding,
        after_record_id=after_record_id,
    )


def read_security_events(
    max_events: int = 500,
    encoding: str = "mbcs",
    after_record_id: int = 0,
) -> ReadResult:
    event_ids = tuple(_SECURITY_CATEGORIES)
    predicate = " or ".join(f"EventID={event_id}" for event_id in event_ids)
    return _read_channel(
        "Security",
        predicate,
        max_events=max_events,
        encoding=encoding,
        after_record_id=after_record_id,
    )


def read_system_events(
    max_events: int = 500,
    encoding: str = "mbcs",
    after_record_id: int = 0,
) -> ReadResult:
    return _read_channel(
        "System",
        "7045",
        max_events=max_events,
        encoding=encoding,
        after_record_id=after_record_id,
    )


def _read_channel(
    channel: str,
    event_filter: str,
    *,
    max_events: int,
    encoding: str,
    after_record_id: int = 0,
) -> ReadResult:
    try:
        proc = subprocess.run(
            [
                system_tool_path("wevtutil"),
                "qe",
                channel,
                f"/q:{_record_id_filter(event_filter, after_record_id)}",
                "/f:xml",
                "/rd:false",
                f"/c:{max_events}",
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
    except OSError as exc:
        raise OSError(f"wevtutil failed: {type(exc).__name__}") from exc
    if proc.returncode != 0:
        raise OSError(clean_text(proc.stderr.strip() or f"wevtutil exited {proc.returncode}", 200))
    events: list[Event] = []
    malformed: list[str] = []
    unsupported = 0
    chunks = _split_event_xml(proc.stdout or "")
    bookmark = after_record_id
    read_through: datetime | None = None
    parser = parse_powershell_xml if channel.startswith("Microsoft-Windows-PowerShell") else parse_security_system_xml
    for chunk in chunks:
        record_id = _event_record_id(chunk)
        try:
            event = parser(chunk)
        except ValueError as exc:
            malformed.append(clean_text(str(exc), 200))
            break
        if record_id is not None:
            bookmark = record_id
        read_through = _event_record_timestamp(chunk) or read_through
        if event is None:
            unsupported += 1
        else:
            events.append(event)
    return ReadResult(
        events=events,
        unsupported=unsupported,
        malformed=malformed,
        metadata={
            "channel": channel,
            "queried_record_count": len(chunks),
            "event_limit": max_events,
            "limit_reached": len(chunks) >= max_events,
            "read_through": read_through.isoformat() if read_through else None,
            "bookmarks": {channel: bookmark} if bookmark > after_record_id else {},
        },
    )


def collect_audit_policy_states(
    *,
    runner: Any = None,
    encoding: str = "mbcs",
) -> dict[str, dict[str, object]]:
    states: dict[str, dict[str, object]] = {}
    for name, guid in _SECURITY_POLICIES.items():
        try:
            proc = (runner or subprocess.run)(
                [system_tool_path("auditpol"), "/get", f"/subcategory:{guid}", "/r"],
                capture_output=True,
                text=True,
                encoding=encoding,
                errors="replace",
                timeout=15,
                shell=False,
                check=False,
            )
            if proc.returncode != 0:
                raise OSError(clean_text(proc.stderr or f"auditpol exited {proc.returncode}", 200))
            rows = list(csv.DictReader(io.StringIO(proc.stdout or "")))
            setting = (rows[0].get("Inclusion Setting") or "").strip() if rows else ""
            folded = setting.casefold()
            if folded in {"success", "failure", "success and failure"}:
                state = "enabled"
            elif folded == "no auditing":
                state = "disabled"
            else:
                state = "unknown"
            states[name] = {
                "guid": guid,
                "status": state,
                "success_enabled": folded in {"success", "success and failure"} if state != "unknown" else None,
                "failure_enabled": folded in {"failure", "success and failure"} if state != "unknown" else None,
                "setting": clean_text(setting, 64) if setting else None,
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            states[name] = {"guid": guid, "status": "unknown", "error": clean_text(str(exc) or type(exc).__name__, 200)}
    return states


def source_metadata(source: str, *, encoding: str = "mbcs") -> dict[str, object]:
    channel = {
        "powershell_operational": "Microsoft-Windows-PowerShell/Operational",
        "windows_security": "Security",
        "windows_system": "System",
    }[source]
    metadata: dict[str, object] = {"retention": read_oldest_channel_record(channel, encoding=encoding)}
    if source == "windows_security":
        policies = collect_audit_policy_states(encoding=encoding)
        metadata["audit_policy"] = policies
        metadata["event_policy"] = {
            str(event_id): policy for event_id, policy in _SECURITY_POLICY_BY_EVENT.items()
        }
        metadata["command_line_audit_policy"] = _check_registry_policy(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
            "ProcessCreationIncludeCmdLine_Enabled",
            encoding=encoding,
        )
    elif source == "powershell_operational":
        metadata["coverage_note"] = "4104 requires PowerShell Script Block Logging policy; channel availability alone does not prove logging is enabled."
        metadata["script_block_audit_policy"] = _check_registry_policy(
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
            "EnableScriptBlockLogging",
            encoding=encoding,
        )
    return metadata


def _check_registry_policy(key: str, value_name: str, *, encoding: str) -> dict[str, object]:
    try:
        proc = subprocess.run(
            [system_tool_path("reg"), "query", key, "/v", value_name],
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=10,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "unknown", "error": clean_text(str(exc) or type(exc).__name__, 160)}
    if proc.returncode != 0:
        return {"status": "unknown", "error": clean_text(proc.stderr or "policy value unavailable", 160)}
    match = re.search(rf"\b{re.escape(value_name)}\s+REG_DWORD\s+(0x[0-9a-f]+|\d+)", proc.stdout, re.IGNORECASE)
    if not match:
        return {"status": "unknown", "error": "policy value not present in registry output"}
    try:
        enabled = int(match.group(1), 0) == 1
    except ValueError:
        return {"status": "unknown", "error": "invalid DWORD policy value"}
    return {"status": "enabled" if enabled else "disabled", "enabled": enabled}


def _event_data(root: ET.Element) -> dict[str, str]:
    block = root.find(f"{_T}EventData")
    if block is None:
        raise ValueError("missing EventData element")
    return {
        node.get("Name", ""): (node.text or "").strip()
        for node in block.findall(f"{_T}Data")
        if node.get("Name")
    }


def _parse_time(text: str) -> datetime:
    parsed = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("SystemTime has no timezone")
    return parsed.astimezone(timezone.utc)


def _to_int(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value, 0)
    except ValueError:
        try:
            return int(value, 16) if value.casefold().startswith("0x") else int(value)
        except ValueError:
            return None


def _security_user(system: ET.Element) -> str | None:
    security = system.find(f"{_T}Security")
    return security.get("UserID") if security is not None else None


def _first(fields: dict[str, str], *names: str) -> str | None:
    return next((fields[name] for name in names if fields.get(name)), None)
