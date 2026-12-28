from __future__ import annotations

import csv
import io
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from ichnos.collectors.defender import _parse_defender_system_time
from ichnos.collectors.eventlog import _event_record_id, _record_id_filter
from ichnos.collectors.sysmon import _require, _split_event_xml
from ichnos.sanitize import bound_raw_evidence, clean_text, normalize_image
from ichnos.schema.event import Event
from ichnos.windows import system_tool_path

_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_T = f"{{{_NS}}}"

WFP_SUBCATEGORY_NAME = "Filtering Platform Connection"
WFP_SUBCATEGORY_GUID = "{0CCE9226-69AE-11D9-BED3-505054503030}"
WFP_HIGH_VOLUME_DISCLOSURE = (
    "Security events 5156 and 5154 require opt-in Windows 'Filtering Platform Connection' "
    "auditing (off by default). Enabling it records every allowed connection and listening "
    "socket and produces high event volume in the Security log. Records carry process ID, "
    "device-path application identity, addresses, ports, and protocol, not DNS hostnames."
)

_CATEGORIES = {
    5156: "wfp_connection",
    5154: "wfp_listen",
}
_DIRECTIONS = {
    "%%14592": "inbound",
    "%%14593": "outbound",
}
_PROTOCOLS = {
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "58": "icmpv6",
}


@dataclass(frozen=True)
class AuditPolicyState:
    subcategory: str
    guid: str
    success_enabled: bool | None
    failure_enabled: bool | None
    raw_setting: str | None
    status: Literal["enabled", "disabled", "unknown"]
    disclosure: str = WFP_HIGH_VOLUME_DISCLOSURE
    error: str | None = None


@dataclass(frozen=True)
class WfpReadResult:
    events: list[Event]
    unsupported: int
    malformed: list[str] = field(default_factory=list)
    audit_policy: AuditPolicyState | None = None
    disclosure: str = WFP_HIGH_VOLUME_DISCLOSURE
    errors: list[str] = field(default_factory=list)
    bookmarks: dict[str, int] = field(default_factory=dict)


def parse_auditpol_csv(output: str) -> AuditPolicyState:
    """Parse ``auditpol /get /subcategory:... /r`` CSV output."""
    lines = [line for line in output.splitlines() if line.strip()]
    if len(lines) < 2:
        return AuditPolicyState(
            subcategory=WFP_SUBCATEGORY_NAME,
            guid=WFP_SUBCATEGORY_GUID,
            success_enabled=None,
            failure_enabled=None,
            raw_setting=None,
            status="unknown",
            error="auditpol output missing policy row",
        )

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    row = next(reader, None)
    if not row:
        return AuditPolicyState(
            subcategory=WFP_SUBCATEGORY_NAME,
            guid=WFP_SUBCATEGORY_GUID,
            success_enabled=None,
            failure_enabled=None,
            raw_setting=None,
            status="unknown",
            error="auditpol output empty",
        )

    setting = clean_text(row.get("Inclusion Setting") or "", max_len=64)
    lowered = setting.casefold()
    if not setting:
        return AuditPolicyState(
            subcategory=WFP_SUBCATEGORY_NAME,
            guid=WFP_SUBCATEGORY_GUID,
            success_enabled=None,
            failure_enabled=None,
            raw_setting=None,
            status="unknown",
            error="missing Inclusion Setting column",
        )

    if lowered == "no auditing":
        success_enabled, failure_enabled = False, False
    elif lowered == "success and failure":
        success_enabled, failure_enabled = True, True
    elif lowered == "success":
        success_enabled, failure_enabled = True, False
    elif lowered == "failure":
        success_enabled, failure_enabled = False, True
    else:
        return AuditPolicyState(
            subcategory=WFP_SUBCATEGORY_NAME,
            guid=WFP_SUBCATEGORY_GUID,
            success_enabled=None,
            failure_enabled=None,
            raw_setting=setting,
            status="unknown",
            error=f"unrecognized audit setting: {setting}",
        )

    return AuditPolicyState(
        subcategory=clean_text(row.get("Subcategory") or WFP_SUBCATEGORY_NAME, max_len=120),
        guid=clean_text(row.get("Subcategory GUID") or WFP_SUBCATEGORY_GUID, max_len=64),
        success_enabled=success_enabled,
        failure_enabled=failure_enabled,
        raw_setting=setting,
        status="enabled" if success_enabled else "disabled",
    )


def check_wfp_audit_policy(
    *,
    runner: Callable[..., Any] | None = None,
    encoding: str = "mbcs",
) -> AuditPolicyState:
    """Read-only check of the Windows Filtering Platform Connection audit setting."""
    if runner is None and sys.platform != "win32":
        return AuditPolicyState(
            subcategory=WFP_SUBCATEGORY_NAME,
            guid=WFP_SUBCATEGORY_GUID,
            success_enabled=None,
            failure_enabled=None,
            raw_setting=None,
            status="unknown",
            error="unsupported_platform",
        )

    run_cmd = runner or subprocess.run
    try:
        proc = run_cmd(
            [system_tool_path("auditpol"), "/get", f"/subcategory:{WFP_SUBCATEGORY_GUID}", "/r"],
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=15,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return AuditPolicyState(
            subcategory=WFP_SUBCATEGORY_NAME,
            guid=WFP_SUBCATEGORY_GUID,
            success_enabled=None,
            failure_enabled=None,
            raw_setting=None,
            status="unknown",
            error="auditpol timed out",
        )
    except (PermissionError, OSError) as exc:
        return AuditPolicyState(
            subcategory=WFP_SUBCATEGORY_NAME,
            guid=WFP_SUBCATEGORY_GUID,
            success_enabled=None,
            failure_enabled=None,
            raw_setting=None,
            status="unknown",
            error=f"auditpol failed: {type(exc).__name__}",
        )

    if proc.returncode != 0:
        detail = clean_text((proc.stderr or proc.stdout or "").strip(), max_len=200)
        return AuditPolicyState(
            subcategory=WFP_SUBCATEGORY_NAME,
            guid=WFP_SUBCATEGORY_GUID,
            success_enabled=None,
            failure_enabled=None,
            raw_setting=None,
            status="unknown",
            error=detail or f"auditpol exited {proc.returncode}",
        )
    return parse_auditpol_csv(proc.stdout or "")


def build_enable_wfp_audit_command() -> list[str]:
    """Return the command to enable Filtering Platform Connection success auditing."""
    return [
        "auditpol",
        "/set",
        f"/subcategory:{WFP_SUBCATEGORY_GUID}",
        "/success:enable",
    ]


def build_restore_wfp_audit_command(prior: AuditPolicyState) -> list[str]:
    """Return the command that restores a previously captured audit policy."""
    if prior.success_enabled is None or prior.failure_enabled is None:
        raise ValueError("cannot restore audit policy from an unknown prior state")
    success_flag = "enable" if prior.success_enabled else "disable"
    failure_flag = "enable" if prior.failure_enabled else "disable"
    return [
        "auditpol",
        "/set",
        f"/subcategory:{WFP_SUBCATEGORY_GUID}",
        f"/success:{success_flag}",
        f"/failure:{failure_flag}",
    ]


def enable_wfp_audit_policy(
    *,
    opt_in: bool = False,
    runner: Callable[..., Any] | None = None,
    encoding: str = "mbcs",
) -> tuple[AuditPolicyState, str | None]:
    """Capture prior audit state and enable 5156/5154 auditing only with explicit opt-in."""
    if not opt_in:
        raise ValueError("explicit opt_in=True is required to enable Filtering Platform auditing")
    prior = check_wfp_audit_policy(runner=runner, encoding=encoding)
    if prior.status == "unknown":
        return prior, prior.error or "cannot verify prior audit policy"

    run_cmd = runner or subprocess.run
    try:
        proc = run_cmd(
            build_enable_wfp_audit_command(),
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=15,
            shell=False,
            check=False,
        )
    except (subprocess.TimeoutExpired, PermissionError, OSError) as exc:
        return prior, f"auditpol enable failed: {type(exc).__name__}"

    if proc.returncode != 0:
        detail = clean_text((proc.stderr or proc.stdout or "").strip(), max_len=200)
        return prior, detail or f"auditpol exited {proc.returncode}"
    return prior, None


def restore_wfp_audit_policy(
    prior: AuditPolicyState,
    *,
    runner: Callable[..., Any] | None = None,
    encoding: str = "mbcs",
) -> str | None:
    """Restore a prior Filtering Platform Connection audit setting on uninstall."""
    cmd = build_restore_wfp_audit_command(prior)
    if runner is None and sys.platform != "win32":
        return "unsupported_platform"
    run_cmd = runner or subprocess.run
    try:
        proc = run_cmd(
            cmd,
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=15,
            shell=False,
            check=False,
        )
    except (subprocess.TimeoutExpired, PermissionError, OSError) as exc:
        return f"auditpol restore failed: {type(exc).__name__}"
    if proc.returncode != 0:
        detail = clean_text((proc.stderr or proc.stdout or "").strip(), max_len=200)
        return detail or f"auditpol exited {proc.returncode}"
    return None


def parse_wfp_xml(xml: str) -> Event | None:
    """Parse one Security 5156 or 5154 Filtering Platform XML event."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"malformed Security WFP XML: {exc}") from exc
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
    category = _CATEGORIES.get(event_id)
    if category is None:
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

    event_data = root.find(f"{_T}EventData")
    if event_data is None:
        raise ValueError("missing EventData element")
    fields: dict[str, str] = {}
    for data in event_data.findall(f"{_T}Data"):
        name = data.get("Name")
        if name:
            fields[name] = (data.text or "").strip()

    pid_raw = fields.get("ProcessID") or fields.get("ProcessId") or ""
    pid: int | None = None
    if pid_raw and pid_raw != "-":
        try:
            pid = int(pid_raw, 0)
        except ValueError as exc:
            raise ValueError(f"invalid ProcessID: {pid_raw!r}") from exc

    app_device_path = fields.get("Application", "")
    image = normalize_image(app_device_path)

    details: dict[str, str] = {"event_channel": event_channel}
    if app_device_path and app_device_path != "-":
        details["application_device_path"] = clean_text(app_device_path, max_len=400)
    protocol_num = fields.get("Protocol", "")
    if protocol_num and protocol_num != "-":
        details["protocol_number"] = protocol_num
        details["protocol"] = _PROTOCOLS.get(protocol_num, protocol_num)
    if event_id == 5156 and fields.get("Direction"):
        raw_dir = fields["Direction"]
        details["direction"] = _DIRECTIONS.get(raw_dir, clean_text(raw_dir, max_len=64))

    optional_pairs = (
        ("SourceAddress", "source_address"),
        ("SourcePort", "source_port"),
        ("DestAddress", "dest_address"),
        ("DestPort", "dest_port"),
        ("FilterRTID", "filter_rtid"),
        ("LayerName", "layer_name"),
        ("LayerRTID", "layer_rtid"),
        ("RemoteUserID", "remote_user_id"),
        ("RemoteMachineID", "remote_machine_id"),
    )
    for src_key, dst_key in optional_pairs:
        value = fields.get(src_key, "")
        if value and value != "-":
            details[dst_key] = clean_text(value, max_len=200)

    unique_time = re.sub(r"[^A-Za-z0-9]", "", system_time)
    raw, raw_truncated = bound_raw_evidence(xml)
    if raw_truncated:
        details["raw_xml_truncated"] = "true"
    return Event(
        event_id=f"wfp:{computer}:{event_channel}:{record_id}:{unique_time}",
        timestamp=timestamp,
        host=computer,
        source="windows_wfp",
        source_event_id=event_id,
        category=category,
        pid=pid,
        image=image,
        details=details,
        # Raw XML may contain paths, SIDs, and endpoints; never send it to an LLM or external service.
        raw=raw,
    )


def read_wfp_events(
    max_events: int = 500,
    *,
    opt_in: bool = False,
    encoding: str = "mbcs",
    runner: Callable[..., Any] | None = None,
    after_record_id: int = 0,
) -> WfpReadResult:
    """Query Security 5156/5154 Filtering Platform events only when explicitly opted in."""
    if not opt_in:
        return WfpReadResult(
            events=[],
            unsupported=0,
            malformed=[],
            audit_policy=None,
            errors=["filtering_platform requires explicit opt-in due to high event volume"],
        )

    audit_state = check_wfp_audit_policy(runner=runner, encoding=encoding)
    run_cmd = runner or subprocess.run
    args = [
        system_tool_path("wevtutil"),
        "qe",
        "Security",
        f"/q:{_record_id_filter('EventID=5156 or EventID=5154', after_record_id)}",
        "/f:xml",
        "/rd:false",
        f"/c:{max_events}",
    ]
    try:
        proc = run_cmd(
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
        return WfpReadResult(
            events=[],
            unsupported=0,
            malformed=["Security: wevtutil timed out after 30 seconds"],
            errors=["Security: wevtutil timed out after 30 seconds"],
            audit_policy=audit_state,
        )
    except OSError as exc:
        return WfpReadResult(
            events=[],
            unsupported=0,
            malformed=[f"Security: {str(exc).strip() or type(exc).__name__}"],
            errors=[f"Security: {str(exc).strip() or type(exc).__name__}"],
            audit_policy=audit_state,
        )

    if proc.returncode != 0:
        detail = (proc.stderr or "").strip() or f"wevtutil exited {proc.returncode}"
        return WfpReadResult(
            events=[],
            unsupported=0,
            malformed=[f"Security: {detail}"],
            errors=[f"Security: {detail}"],
            audit_policy=audit_state,
        )

    events: list[Event] = []
    unsupported = 0
    malformed: list[str] = []
    chunks = _split_event_xml(proc.stdout or "")
    bookmark = after_record_id
    for chunk in chunks:
        record_id = _event_record_id(chunk)
        try:
            parsed = parse_wfp_xml(chunk)
        except ValueError as exc:
            malformed.append(clean_text(str(exc), 200))
            break
        if record_id is not None:
            bookmark = record_id
        if parsed is None:
            unsupported += 1
            continue
        events.append(parsed)

    errors: list[str] = []
    if audit_state.status == "disabled":
        errors.append(
            "Filtering Platform Connection audit policy is disabled; no 5156/5154 events will be logged until opted in"
        )
    elif audit_state.status == "unknown" and audit_state.error:
        errors.append(f"Filtering Platform Connection audit policy unknown ({audit_state.error})")

    return WfpReadResult(
        events=events,
        unsupported=unsupported,
        malformed=malformed,
        audit_policy=audit_state,
        errors=errors,
        bookmarks={"Security": bookmark} if bookmark > after_record_id else {},
    )
