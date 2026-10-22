from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone

from ichnos.schema.event import Event

_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_T = f"{{{_NS}}}"
_UTC_FMT = "%Y-%m-%d %H:%M:%S.%f"
_CATEGORY = {
    1: "process_create",
    3: "network_connect",
    11: "file_create",
    22: "dns_query",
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
    timestamp = _parse_utc(utc_raw)

    process_guid = fields.get("ProcessGuid")
    pid = _optional_int(fields.get("ProcessId"), "ProcessId")
    image = fields.get("Image")
    user = fields.get("User")
    command_line: str | None = None
    parent_guid: str | None = None
    parent_image: str | None = None
    file_hash: str | None = None
    details: dict[str, str] = {}

    if sysmon_id == 1:
        command_line = fields.get("CommandLine")
        parent_guid = fields.get("ParentProcessGuid")
        parent_image = fields.get("ParentImage")
        md5, sha256, imp = _split_hashes(fields.get("Hashes", ""))
        file_hash = sha256 or None
        details = _details_from(fields, _EVENT1_TOP | {"Hashes"})
        if md5:
            details["MD5"] = md5
        if imp:
            details["IMPHASH"] = imp
    else:
        details = _details_from(fields, _COMMON_TOP)

    return Event(
        event_id=f"sysmon:{computer}:{record_id}",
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
