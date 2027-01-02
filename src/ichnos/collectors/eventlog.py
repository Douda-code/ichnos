from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from ichnos.collectors.defender import _parse_defender_system_time
from ichnos.collectors.sysmon import _T, _split_event_xml
from ichnos.sanitize import clean_text
from ichnos.windows import system_tool_path


def _event_record_id(xml: str) -> int | None:
    try:
        root = ET.fromstring(xml)
        system = root.find(f"{_T}System")
        value = system.findtext(f"{_T}EventRecordID") if system is not None else None
        return int(value) if value else None
    except (ET.ParseError, TypeError, ValueError):
        return None


def _event_record_timestamp(xml: str) -> datetime | None:
    try:
        root = ET.fromstring(xml)
        system = root.find(f"{_T}System")
        time_node = system.find(f"{_T}TimeCreated") if system is not None else None
        system_time = time_node.get("SystemTime") if time_node is not None else None
        return _parse_defender_system_time(system_time) if system_time else None
    except (ET.ParseError, TypeError, ValueError):
        return None


def _event_record_bookmark(chunks: list[str]) -> int | None:
    record_ids = [value for chunk in chunks if (value := _event_record_id(chunk)) is not None]
    return max(record_ids, default=None)


def _record_id_filter(event_filter: str | None, after_record_id: int) -> str:
    if isinstance(after_record_id, bool) or after_record_id < 0:
        raise ValueError("after_record_id must be a non-negative integer")
    predicates = []
    if event_filter:
        predicates.append(f"({event_filter})")
    predicates.append(f"EventRecordID > {after_record_id}")
    return "*[System[" + " and ".join(predicates) + "]]"


def read_oldest_channel_record(
    channel: str,
    *,
    runner: Any = None,
    encoding: str = "mbcs",
) -> dict[str, object]:
    """Return the oldest retained record observed from a channel, or explicit unknown."""
    result: dict[str, object] = {
        "channel": channel[:120],
        "status": "unknown",
        "oldest_record_id": None,
        "oldest_timestamp": None,
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    try:
        proc = (runner or subprocess.run)(
            [system_tool_path("wevtutil"), "qe", channel, "/f:xml", "/c:1", "/rd:false"],
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=30,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        result["error"] = "channel retention query timed out"
        return result
    except OSError as exc:
        result["error"] = f"channel retention query failed: {type(exc).__name__}"
        return result
    if proc.returncode != 0:
        result["error"] = clean_text(
            (proc.stderr or proc.stdout or f"wevtutil exited {proc.returncode}").strip(),
            max_len=200,
        )
        return result

    chunks = _split_event_xml(proc.stdout or "")
    if not chunks:
        result["status"] = "empty"
        return result
    try:
        root = ET.fromstring(chunks[0])
        system = root.find(f"{_T}System")
        if system is None:
            raise ValueError("missing System element")
        observed_channel = system.findtext(f"{_T}Channel")
        if not observed_channel:
            raise ValueError("oldest channel record is missing Channel")
        if observed_channel.casefold() != channel.casefold():
            raise ValueError("queried event belongs to a different channel")
        record_id_text = system.findtext(f"{_T}EventRecordID")
        time_node = system.find(f"{_T}TimeCreated")
        system_time = time_node.get("SystemTime") if time_node is not None else None
        if not record_id_text or not system_time:
            raise ValueError("missing EventRecordID or TimeCreated")
        record_id = int(record_id_text)
        timestamp = _parse_defender_system_time(system_time)
    except (ET.ParseError, ValueError, TypeError):
        result["error"] = "oldest channel record was malformed or incomplete"
        return result
    result.update(
        {
            "status": "known",
            "oldest_record_id": record_id,
            "oldest_timestamp": timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }
    )
    return result


def channel_metadata(channel: str, **kwargs: Any) -> dict[str, object]:
    """Wrap retention evidence using a stable source-metadata shape."""
    return {"retention": read_oldest_channel_record(channel, **kwargs)}
