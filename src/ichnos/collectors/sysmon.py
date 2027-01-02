from __future__ import annotations

import hashlib
import os
import subprocess
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ichnos.sanitize import bound_raw_evidence, clean_text, normalize_image, parse_zone_fields
from ichnos.schema.event import Event
from ichnos.windows import system_tool_path

_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_T = f"{{{_NS}}}"
_UTC_FMT = "%Y-%m-%d %H:%M:%S.%f"
_CATEGORY = {
    1: "process_create",
    2: "file_time_change",
    4: "sensor_state",
    5: "process_terminate",
    3: "network_connect",
    8: "remote_thread",
    10: "process_access",
    11: "file_create",
    12: "registry_change",
    13: "registry_set",
    14: "registry_rename",
    15: "file_stream",
    16: "config_change",
    19: "wmi_event",
    20: "wmi_event",
    21: "wmi_event",
    22: "dns_query",
    23: "file_delete",
    25: "process_tampering",
    26: "file_delete",
    255: "sensor_health",
}
_WMI_KINDS = {
    19: "filter",
    20: "consumer",
    21: "binding",
}
_EVENT1_TOP = frozenset(
    {
        "ProcessGuid",
        "ProcessId",
        "Image",
        "CommandLine",
        "User",
        "ParentProcessGuid",
        "ParentImage",
    }
)
_COMMON_TOP = frozenset({"ProcessGuid", "ProcessId", "Image", "User"})


@dataclass(frozen=True)
class ReadResult:
    events: list[Event]
    unsupported: int
    malformed: list[str]
    metadata: dict[str, object] = field(default_factory=dict)


def parse_sysmon_xml(xml: str) -> Event | None:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"malformed Sysmon XML: {exc}") from exc
    if root.tag != f"{_T}Event":
        raise ValueError("root element is not Event")

    system = root.find(f"{_T}System")
    if system is None:
        raise ValueError("missing System element")
    event_id_text = _require(system, "EventID", "System.EventID")
    computer = _require(system, "Computer", "System.Computer")
    record_id = _require(system, "EventRecordID", "System.EventRecordID")
    try:
        sysmon_id = int(event_id_text)
    except ValueError as exc:
        raise ValueError("invalid System.EventID") from exc
    category = _CATEGORY.get(sysmon_id)
    if category is None:
        return None

    fields = _event_data_fields(root)
    utc_raw = fields.get("UtcTime")
    if not utc_raw:
        raise ValueError("missing EventData UtcTime")
    utc_time = _parse_utc(utc_raw)
    timestamp = utc_time

    process_guid = fields.get("ProcessGuid")
    pid = _optional_int(fields.get("ProcessId"), "ProcessId")
    image = normalize_image(fields.get("Image"))
    user = fields.get("User")
    command_line: str | None = None
    parent_guid: str | None = None
    parent_image: str | None = None
    file_hash: str | None = None
    details: dict[str, str] = {}

    if sysmon_id == 5:
        if not process_guid:
            raise ValueError("missing EventData ProcessGuid for process termination")
        rule_name = fields.get("RuleName", "")
        if rule_name not in {"", "-"}:
            details["rule_name"] = rule_name
    elif sysmon_id == 4:
        # Service state records describe Sysmon itself, not an observed process.
        process_guid = None
        pid = None
        image = None
        user = None
        execution = system.find(f"{_T}Execution")
        service_process_id = execution.get("ProcessID") if execution is not None else None
        state = fields.get("State")
        version = fields.get("Version")
        schema_version = fields.get("SchemaVersion")
        if state is not None:
            details["state"] = clean_text(state, 50)
        if version:
            details["sysmon_version"] = clean_text(version, 100)
        if schema_version:
            details["schema_version"] = clean_text(schema_version, 100)
        if service_process_id:
            # This is the Sysmon service PID; it changes when the service restarts.
            details["service_process_id"] = service_process_id
    elif sysmon_id == 1:
        command_line_value = fields.get("CommandLine", "")
        command_line = clean_text(command_line_value, 8192) if command_line_value else None
        if len(command_line_value) > 8192:
            details["command_line_truncated"] = "true"
        parent_guid = fields.get("ParentProcessGuid")
        parent_image = normalize_image(fields.get("ParentImage"))
        md5, sha256, imp = _split_hashes(fields.get("Hashes", ""))
        file_hash = sha256 or None
        details = _details_from(fields, _EVENT1_TOP | {"Hashes"})
        if md5:
            details["MD5"] = md5
        if imp:
            details["IMPHASH"] = imp
    elif sysmon_id == 15:
        details = _details_from(fields, _COMMON_TOP | {"TargetFilename", "Hash", "Contents"})
        target_filename = fields.get("TargetFilename", "")
        target_file, stream_name = _split_target_stream(target_filename)
        if target_file:
            details["target_file"] = target_file
        if stream_name:
            details["stream_name"] = stream_name

        md5, sha256, imp = _split_hashes(fields.get("Hash", ""))
        if stream_name:
            if sha256:
                details["stream_sha256"] = sha256
        else:
            file_hash = sha256 or None
        if md5:
            details["MD5"] = md5
        if imp:
            details["IMPHASH"] = imp

        _apply_event15_contents(details, fields.get("Contents", ""))
    elif sysmon_id in {12, 13}:
        target_object = fields.get("TargetObject")
        if not target_object:
            raise ValueError("missing EventData TargetObject")
        details = {
            "event_type": fields.get("EventType", ""),
            "target_object": clean_text(target_object, 1000),
        }
        if details["event_type"] == "":
            del details["event_type"]

        rule_name = fields.get("RuleName", "")
        if rule_name not in {"", "-"}:
            details["rule_name"] = rule_name

        if sysmon_id == 13:
            value_data = fields.get("Details", "")
            if value_data != "":
                details["value_data"] = clean_text(value_data, 1000)
                # Registry value payloads can be long/binary-like; keep evidence but enforce bounded size.
                if len(value_data) > 1000:
                    details["value_data_truncated"] = "true"
    elif sysmon_id == 2:
        target_filename = fields.get("TargetFilename")
        if not target_filename:
            raise ValueError("missing EventData TargetFilename")
        details = _details_from(fields, _COMMON_TOP)
        details = {key: clean_text(value, 1000) for key, value in details.items()}
    elif sysmon_id == 14:
        target_object = fields.get("TargetObject")
        new_name = fields.get("NewName")
        if not target_object or not new_name:
            raise ValueError("missing EventData TargetObject or NewName")
        details = _details_from(
            fields,
            _COMMON_TOP | {"TargetObject", "NewName", "EventType"},
        )
        details.update(
            {
                "target_object": clean_text(target_object, 1000),
                "new_name": clean_text(new_name, 1000),
                "event_type": "rename",
            }
        )
    elif sysmon_id == 8:
        process_guid = fields.get("SourceProcessGuid") or None
        pid = _optional_int(fields.get("SourceProcessId"), "SourceProcessId")
        image = normalize_image(fields.get("SourceImage"))
        user = fields.get("SourceUser") or None
        details = _details_from(
            fields,
            {"SourceProcessGuid", "SourceProcessId", "SourceImage", "SourceUser"},
        )
        if details.get("TargetImage"):
            normalized_target = normalize_image(details["TargetImage"])
            if normalized_target:
                details["TargetImage"] = normalized_target
            else:
                del details["TargetImage"]
    elif sysmon_id == 10:
        process_guid = fields.get("SourceProcessGUID") or fields.get("SourceProcessGuid") or None
        pid = _optional_int(fields.get("SourceProcessId"), "SourceProcessId")
        image = normalize_image(fields.get("SourceImage"))
        user = fields.get("SourceUser") or None
        details = _details_from(
            fields,
            {"SourceProcessGUID", "SourceProcessGuid", "SourceProcessId", "SourceImage", "SourceUser"},
        )
        if details.get("TargetImage"):
            normalized_target = normalize_image(details["TargetImage"])
            if normalized_target:
                details["TargetImage"] = normalized_target
            else:
                del details["TargetImage"]
        if "CallTrace" in details and len(details["CallTrace"]) > 500:
            details["CallTrace"] = details["CallTrace"][:500]
            details["call_trace_truncated"] = "true"
    elif sysmon_id == 16:
        process_guid = None
        pid = None
        image = None
        user = None
        details = _details_from(fields, frozenset())
        _, sha256, _ = _split_hashes(fields.get("ConfigurationFileHash", ""))
        if sha256:
            details["configuration_sha256"] = sha256
    elif sysmon_id in _WMI_KINDS:
        process_guid = None
        pid = None
        image = None
        user = fields.get("User") or None
        details = _details_from(fields, frozenset({"User"}))
        details["wmi_kind"] = _WMI_KINDS[sysmon_id]
    elif sysmon_id in {23, 26}:
        md5, sha256, imp = _split_hashes(fields.get("Hashes", ""))
        file_hash = sha256 or None
        details = _details_from(fields, _COMMON_TOP | {"Hashes"})
        if md5:
            details["MD5"] = md5
        if imp:
            details["IMPHASH"] = imp
        details["archived"] = "true" if sysmon_id == 23 else "false"
    elif sysmon_id == 25:
        details = _details_from(fields, _COMMON_TOP | {"Type"})
        if fields.get("Type"):
            details["tampering_type"] = fields["Type"]
    elif sysmon_id == 255:
        process_guid = None
        pid = None
        image = None
        user = None
        details = {}
        error_id = fields.get("ID")
        description = fields.get("Description")
        if error_id:
            details["sysmon_error_id"] = error_id
        if description:
            details["description"] = clean_text(description, 1000)
    else:
        details = _details_from(fields, _COMMON_TOP)

    time_created = system.find(f"{_T}TimeCreated")
    system_time = time_created.get("SystemTime") if time_created is not None else None
    if not system_time:
        raise ValueError("missing TimeCreated/@SystemTime")
    unique_time = re.sub(r"[^A-Za-z0-9]", "", system_time)
    if system_time:
        try:
            logged_at = _parse_system_time(system_time)
        except ValueError:
            details["timestamp_source"] = "sysmon_utc_time"
        else:
            details["logged_at_utc"] = _iso_utc(logged_at)
            skew = (logged_at - utc_time).total_seconds()
            if abs(skew) > 30:
                # One wrong source clock must not hide events from time-window queries.
                # Keep the original UtcTime as evidence while anchoring queries on log time.
                timestamp = logged_at
                details["sysmon_utc_time"] = _iso_utc(utc_time)
                details["clock_skew_seconds"] = str(round(skew))
                details["timestamp_source"] = "log_time"
            else:
                details["timestamp_source"] = "sysmon_utc_time"
    else:
        details["timestamp_source"] = "sysmon_utc_time"

    raw, raw_truncated = bound_raw_evidence(xml)
    if raw_truncated:
        details["raw_xml_truncated"] = "true"
    return Event(
        event_id=f"sysmon:{clean_text(computer, 255)}:{record_id}:{unique_time}",
        timestamp=timestamp,
        host=clean_text(computer, 255),
        source="sysmon",
        source_event_id=sysmon_id,
        category=category,
        process_guid=process_guid,
        pid=pid,
        image=clean_text(image, 1000) if image else None,
        command_line=command_line,
        user=clean_text(user, 255) if user else None,
        parent_guid=clean_text(parent_guid, 100) if parent_guid else None,
        parent_image=clean_text(parent_image, 1000) if parent_image else None,
        file_hash=file_hash,
        details=details,
        # Raw XML is evidentiary and may contain secrets; never send it to external services or an LLM.
        raw=raw,
    )


def read_sysmon_events(
    max_events: int = 1000,
    encoding: str = "utf-8",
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
                "Microsoft-Windows-Sysmon/Operational",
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
            parsed = parse_sysmon_xml(chunk)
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
                {"Microsoft-Windows-Sysmon/Operational": bookmark}
                if bookmark > after_record_id
                else {}
            ),
        },
    )


def _split_event_xml(text: str) -> list[str]:
    tag_open = "<Event"
    tag_close = "</Event>"
    chunks: list[str] = []
    start = 0
    while True:
        i = text.find(tag_open, start)
        if i < 0:
            break
        j = text.find(tag_close, i)
        if j < 0:
            chunks.append(text[i:])
            break
        chunks.append(text[i : j + len(tag_close)])
        start = j + len(tag_close)
    return chunks


def _require(parent: ET.Element, local: str, label: str) -> str:
    el = parent.find(f"{_T}{local}")
    if el is None or not (el.text and el.text.strip()):
        raise ValueError(f"missing {label}")
    return el.text.strip()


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


def _parse_utc(text: str) -> datetime:
    try:
        return datetime.strptime(text, _UTC_FMT).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError("invalid UtcTime") from exc


def _parse_system_time(text: str) -> datetime:
    value = text.strip()
    if value.endswith("Z"):
        value = value[:-1]
    if "." in value:
        base, fraction = value.rsplit(".", 1)
        if len(fraction) > 6:
            # strptime accepts at most six fractional digits for %f; Windows log time
            # commonly has seven digits, so truncate to keep parseable UTC precision.
            value = f"{base}.{fraction[:6]}"
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f")
    except ValueError:
        try:
            dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
        except ValueError as exc:
            raise ValueError(f"invalid SystemTime: {text!r}") from exc
    return dt.replace(tzinfo=timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _optional_int(text: str | None, label: str) -> int | None:
    if text is None or text == "":
        return None
    try:
        return int(text)
    except ValueError as exc:
        raise ValueError(f"invalid {label}") from exc


def _split_hashes(raw: str) -> tuple[str, str, str]:
    md5 = sha256 = imp = ""
    for part in raw.split(","):
        part = part.strip()
        if part.startswith("MD5="):
            md5 = part[4:]
        elif part.startswith("SHA256="):
            sha256 = part[7:]
        elif part.startswith("IMPHASH="):
            imp = part[8:]
    return md5, sha256, imp


def _details_from(fields: dict[str, str], exclude: frozenset[str]) -> dict[str, str]:
    # Plain strings only so JSON persistence never sees exotic types.
    skip = exclude | {"UtcTime"}
    return {k: clean_text(v, 1000) for k, v in fields.items() if k not in skip and v != ""}


def _split_target_stream(path: str) -> tuple[str, str | None]:
    if path == "":
        return "", None
    stream_sep = path.find(":", 2)
    if stream_sep == -1:
        return path, None
    return path[:stream_sep], path[stream_sep + 1 :] or None


def _apply_event15_contents(details: dict[str, str], contents: str) -> None:
    if "[ZoneTransfer]" not in contents:
        if contents != "":
            details["contents"] = contents[:500]
        return
    details.update(parse_zone_fields(contents, stripped_flag_key="host_url_query_stripped"))


_SHA256_RE = re.compile(r"\b([A-Fa-f0-9]{64})\b")
_RULE_LINE_RE = re.compile(r"^\s*-\s*([A-Za-z0-9_]+)\s+onmatch\s*[:=]\s*(include|exclude)\b", re.IGNORECASE)
_RULE_EVENT_IDS = {
    "processcreate": (1,),
    "filecreatetime": (2,),
    "networkconnect": (3,),
    "processterminate": (5,),
    "driverload": (6,),
    "imageload": (7,),
    "createremotethread": (8,),
    "rawaccessread": (9,),
    "processaccess": (10,),
    "filecreate": (11,),
    "registryevent": (12, 13, 14),
    "filecreatestreamhash": (15,),
    "configurationchange": (16,),
    "pipeevent": (17, 18),
    "wmievent": (19, 20, 21),
    "dnsquery": (22,),
    "filedelete": (23, 26),
    "clipboardchange": (24,),
    "processtampering": (25,),
}


def read_sysmon_config_summary(
    *,
    runner: Callable[..., Any] | None = None,
    encoding: str = "mbcs",
) -> dict[str, object] | None:
    """Read active Sysmon config SHA-256 and rule-group modes via ``sysmon -c``."""
    if runner is None and sys.platform != "win32":
        return None
    run_cmd = runner or subprocess.run
    if runner is None:
        system_root = os.environ.get("SystemRoot")
        executables = (
            tuple(
                str(candidate.resolve())
                for candidate in (
                    Path(system_root) / "Sysmon64.exe",
                    Path(system_root) / "Sysmon.exe",
                    Path(system_root) / "System32" / "Sysmon64.exe",
                    Path(system_root) / "System32" / "Sysmon.exe",
                )
                if candidate.is_file()
            )
            if system_root
            else ()
        )
    else:
        executables = ("sysmon64", "sysmon")
    for exe in executables:
        try:
            proc = run_cmd(
                [exe, "-c"],
                capture_output=True,
                text=True,
                encoding=encoding,
                errors="replace",
                timeout=10,
                shell=False,
                check=False,
            )
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode != 0:
            continue
        output = (proc.stdout or "").strip()
        if not output:
            continue

        reported_config_hash: str | None = None
        rules: dict[str, str] = {}
        for line in output.splitlines():
            if reported_config_hash is None and "sha256" in line.casefold():
                match = _SHA256_RE.search(line)
                if match:
                    reported_config_hash = match.group(1).upper()
            rule_match = _RULE_LINE_RE.match(line)
            if rule_match:
                rules[rule_match.group(1)] = rule_match.group(2).lower()

        config_identity = reported_config_hash
        identity_kind = "reported_config_sha256" if reported_config_hash else "unknown"
        if reported_config_hash is None:
            normalized = "\n".join(line.strip() for line in output.splitlines() if line.strip())
            if normalized:
                config_identity = hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest().upper()
                identity_kind = "normalized_sysmon_summary_sha256"
        config_hash = config_identity

        return {
            "config_hash": config_hash,
            "config_identity": config_identity,
            "config_identity_kind": identity_kind,
            "reported_config_sha256": reported_config_hash,
            "rules": rules,
            "rule_coverage": {
                "groups": {
                    name: {
                        "onmatch": mode,
                        "event_ids": list(_RULE_EVENT_IDS.get(name.casefold(), ())),
                        "mapping": "known" if name.casefold() in _RULE_EVENT_IDS else "unknown",
                    }
                    for name, mode in rules.items()
                },
                "known_event_ids": sorted(
                    {
                        event_id
                        for name in rules
                        for event_id in _RULE_EVENT_IDS.get(name.casefold(), ())
                    }
                ),
                "unknown_rule_groups": sorted(
                    name for name in rules if name.casefold() not in _RULE_EVENT_IDS
                ),
                "meaning": "Rule groups are configuration evidence only; include/exclude rules and filters are conditional, not proof of observed events.",
            },
        }
    return None


def read_sysmon_config_identity(
    *,
    runner: Callable[..., Any] | None = None,
    encoding: str = "mbcs",
) -> str | None:
    """Return SHA-256 identity of the active Sysmon config via ``sysmon -c``, or None."""
    summary = read_sysmon_config_summary(runner=runner, encoding=encoding)
    if summary is None:
        return None
    identity = summary.get("config_identity")
    return str(identity) if identity else None
