from __future__ import annotations

import hashlib
import subprocess
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ichnos.sanitize import normalize_image, parse_zone_fields
from ichnos.schema.event import Event

_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_T = f"{{{_NS}}}"
_UTC_FMT = "%Y-%m-%d %H:%M:%S.%f"
_CATEGORY = {
    1: "process_create",
    4: "sensor_state",
    5: "process_terminate",
    3: "network_connect",
    8: "remote_thread",
    10: "process_access",
    11: "file_create",
    12: "registry_change",
    13: "registry_set",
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
        raise ValueError(f"invalid System.EventID: {event_id_text!r}") from exc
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
            details["state"] = state[:50]
        if version:
            details["sysmon_version"] = version
        if schema_version:
            details["schema_version"] = schema_version
        if service_process_id:
            # This is the Sysmon service PID; it changes when the service restarts.
            details["service_process_id"] = service_process_id
    elif sysmon_id == 1:
        command_line = fields.get("CommandLine")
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
            "target_object": target_object,
        }
        if details["event_type"] == "":
            del details["event_type"]

        rule_name = fields.get("RuleName", "")
        if rule_name not in {"", "-"}:
            details["rule_name"] = rule_name

        if sysmon_id == 13:
            value_data = fields.get("Details", "")
            if value_data != "":
                details["value_data"] = value_data[:1000]
                # Registry value payloads can be long/binary-like; keep evidence but enforce bounded size.
                if len(value_data) > 1000:
                    details["value_data_truncated"] = "true"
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
            details["description"] = description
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

    return Event(
        event_id=f"sysmon:{computer}:{record_id}:{unique_time}",
        timestamp=timestamp,
        host=computer,
        source="sysmon",
        source_event_id=sysmon_id,
        category=category,
        process_guid=process_guid,
        pid=pid,
        image=image,
        command_line=command_line,
        user=user,
        parent_guid=parent_guid,
        parent_image=parent_image,
        file_hash=file_hash,
        details=details,
        # Raw XML is evidentiary and may contain secrets; never send it to external services or an LLM.
        raw=xml,
    )


def read_sysmon_events(
    max_events: int = 1000,
    encoding: str = "utf-8",
) -> ReadResult:
    try:
        proc = subprocess.run(
            [
                "wevtutil",
                "qe",
                "Microsoft-Windows-Sysmon/Operational",
                "/f:xml",
                f"/c:{max_events}",
                "/rd:true",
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
    for chunk in _split_event_xml(proc.stdout):
        try:
            parsed = parse_sysmon_xml(chunk)
        except ValueError as exc:
            malformed.append(str(exc))
            continue
        if parsed is None:
            unsupported += 1
            continue
        events.append(parsed)
    return ReadResult(events=events, unsupported=unsupported, malformed=malformed)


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
        raise ValueError(f"invalid UtcTime: {text!r}") from exc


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
        raise ValueError(f"invalid {label}: {text!r}") from exc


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
    return {k: v for k, v in fields.items() if k not in skip and v != ""}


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
_RULE_LINE_RE = re.compile(r"^\s*-\s*([A-Za-z0-9_]+)\s+onmatch:\s*(include|exclude)\b", re.IGNORECASE)


def read_sysmon_config_summary(
    *,
    runner: Callable[..., Any] | None = None,
    encoding: str = "mbcs",
) -> dict[str, object] | None:
    """Read active Sysmon config SHA-256 and rule-group modes via ``sysmon -c``."""
    if runner is None and sys.platform != "win32":
        return None
    run_cmd = runner or subprocess.run
    for exe in ("sysmon64", "sysmon"):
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

        config_hash: str | None = None
        rules: dict[str, str] = {}
        for line in output.splitlines():
            if config_hash is None and "sha256" in line.casefold():
                match = _SHA256_RE.search(line)
                if match:
                    config_hash = match.group(1).upper()
            rule_match = _RULE_LINE_RE.match(line)
            if rule_match:
                rules[rule_match.group(1)] = rule_match.group(2).lower()

        if config_hash is None:
            normalized = "\n".join(line.strip() for line in output.splitlines() if line.strip())
            if normalized:
                config_hash = hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest().upper()

        return {
            "config_hash": config_hash,
            "rules": rules,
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
    config_hash = summary.get("config_hash")
    return str(config_hash) if config_hash else None
