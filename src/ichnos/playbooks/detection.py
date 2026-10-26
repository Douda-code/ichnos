from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal
from urllib.parse import urlsplit

from ichnos.query.api import Query
from ichnos.schema.event import Event


@dataclass(frozen=True)
class TimelineEntry:
    timestamp: datetime
    source: Literal["sysmon", "defender"]
    kind: str
    summary: str
    event_id: str


@dataclass(frozen=True)
class Report:
    title: str
    entries: tuple[TimelineEntry, ...]
    process_lineage: tuple[str, ...]
    caveats: tuple[str, ...]


def run_detection_playbook(query: Query, detection: Event) -> Report:
    chain = query.detection_chain(detection)

    lineage = _build_lineage(query, chain.process)
    process_lineage = tuple(ev.image or "<unknown image>" for ev in lineage)

    caveats: list[str] = list(chain.caveats)
    if _lineage_incomplete(chain.process, query):
        caveats.append(
            "Process ancestry is incomplete: the parent's creation event is not in the database."
        )

    entries: list[TimelineEntry] = []
    seen_entry_ids: set[str] = set()

    def add_entry(ev: Event) -> None:
        if ev.event_id in seen_entry_ids:
            return
        seen_entry_ids.add(ev.event_id)
        entries.append(_entry_from_event(ev))

    if chain.process is not None:
        add_entry(chain.process)

    for ev in chain.detection_events:
        add_entry(ev)

    process_create_id = chain.process.event_id if chain.process is not None else None
    for ev in chain.process_events[:50]:
        if process_create_id is not None and ev.event_id == process_create_id:
            continue
        add_entry(ev)

    for ev in chain.config_changes:
        add_entry(ev)

    evidence_count = 0
    evidence_host = _download_host(detection)
    if chain.detection_events and evidence_host:
        first_detection = chain.detection_events[0]
        download_start = first_detection.timestamp - timedelta(seconds=60)
        # Store windows are [start, end), so add 1 microsecond to include first_detection.
        download_end = first_detection.timestamp + timedelta(microseconds=1)

        dns_events = query.events_in_window(download_start, download_end, category="dns_query")
        for ev in dns_events:
            query_name = (ev.details.get("QueryName") or ev.details.get("query_name") or "").strip().lower()
            if query_name == evidence_host:
                add_entry(_download_evidence_entry(ev))
                evidence_count += 1

        net_events = query.events_in_window(download_start, download_end, category="network_connect")
        for ev in net_events:
            destination = (
                ev.details.get("DestinationHostname")
                or ev.details.get("destination_hostname")
                or ""
            ).strip().lower()
            if evidence_host in destination:
                add_entry(_download_evidence_entry(ev))
                evidence_count += 1

    if chain.detection_events:
        file_path = detection.details.get("file_path")
        if file_path:
            first_detection = chain.detection_events[0]
            stream_start = first_detection.timestamp - timedelta(seconds=60)
            stream_end = first_detection.timestamp + timedelta(seconds=60)
            file_streams = query.events_in_window(
                stream_start,
                stream_end,
                category="file_stream",
            )
            for ev in file_streams:
                if ev.details.get("target_file") == file_path:
                    add_entry(ev)

    if evidence_host and evidence_count == 0:
        caveats.append("No DNS or network event for the download host was recorded.")

    ordered_entries = tuple(
        sorted(
            entries,
            key=lambda item: (
                item.timestamp,
                item.source,
                item.kind,
                item.event_id,
            ),
        )
    )

    caveats.append(
        "Sysmon records network, file, registry and stream events only when a configuration rule matches. No event means no rule matched, not that nothing happened."
    )
    caveats.append(
        "This report states what was recorded. It does not decide whether anything was malicious."
    )
    if chain.process is None:
        caveats.append("No Sysmon process matched this detection.")

    title_name = detection.details.get("threat_name") or detection.details.get("detection_id") or detection.event_id
    return Report(
        title=f"Detection report: {title_name}",
        entries=ordered_entries,
        process_lineage=process_lineage,
        caveats=tuple(dict.fromkeys(caveats)),
    )


def render_report(report: Report) -> str:
    lines: list[str] = []
    lines.append(_clean(report.title))

    lines.append("")
    lines.append("Process lineage")
    if report.process_lineage:
        for image in report.process_lineage:
            lines.append(f"- {_clean(image)}")
    else:
        lines.append("- (none)")

    lines.append("")
    lines.append("Timeline")
    if report.entries:
        for entry in report.entries:
            stamp = entry.timestamp.strftime("%H:%M:%S.%f")[:12]
            lines.append(
                f"{stamp} UTC  [{_clean(entry.source)}/{_clean(entry.kind)}]  {_clean(entry.summary)}  ({_clean(entry.event_id)})"
            )
    else:
        lines.append("(no events)")

    lines.append("")
    lines.append("Limits and caveats")
    if report.caveats:
        for caveat in report.caveats:
            lines.append(f"- {_clean(caveat)}")
    else:
        lines.append("- (none)")

    return "\n".join(lines)


def _build_lineage(query: Query, process: Event | None) -> list[Event]:
    if process is None or process.process_guid is None:
        return []
    ancestors = query.ancestors(process.process_guid, max_depth=10)
    return list(reversed(ancestors)) + [process]


def _lineage_incomplete(query_process: Event | None, query: Query) -> bool:
    if query_process is None or query_process.parent_guid is None:
        return False
    ancestors = query.ancestors(query_process.process_guid or "", max_depth=10)
    if not ancestors:
        return True
    expected = query_process.parent_guid
    for ev in ancestors:
        if ev.process_guid != expected:
            return True
        expected = ev.parent_guid
    return expected is not None


def _entry_from_event(event: Event) -> TimelineEntry:
    return TimelineEntry(
        timestamp=event.timestamp,
        source="defender" if event.source == "defender" else "sysmon",
        kind=event.category,
        summary=_summary_for(event),
        event_id=event.event_id,
    )


def _download_evidence_entry(event: Event) -> Event:
    evidence = dict(event.details)
    evidence["download_evidence_note"] = "true"
    return Event(
        event_id=event.event_id,
        timestamp=event.timestamp,
        host=event.host,
        source=event.source,
        source_event_id=event.source_event_id,
        category=event.category,
        process_guid=event.process_guid,
        pid=event.pid,
        image=event.image,
        command_line=event.command_line,
        user=event.user,
        parent_guid=event.parent_guid,
        parent_image=event.parent_image,
        file_hash=event.file_hash,
        details=evidence,
        raw=event.raw,
    )


def _summary_for(event: Event) -> str:
    if event.category == "defender_detection":
        threat = _clean_field(event.details.get("threat_name") or "(unknown threat)")
        severity = _clean_field(event.details.get("severity") or "(unknown)")
        return f"Defender detected {threat} (severity: {severity})"

    if event.category == "defender_action":
        threat = _clean_field(event.details.get("threat_name") or "(unknown threat)")
        action = _clean_field(event.details.get("action") or "(none)")
        if action.lower() == "not applicable":
            return f"Defender took action on {threat}"
        return f"Defender took action on {threat}: {action}"

    if event.category == "process_create":
        image = _clean_field(event.image or "(unknown image)")
        pid = "?" if event.pid is None else str(event.pid)
        parent = _clean_field(event.parent_image or "(unknown parent)")
        cmd = _clean_field(event.command_line or "", max_len=120)
        if cmd:
            return f"Process started: {image} (pid {pid}, parent {parent}, cmd {cmd})"
        return f"Process started: {image} (pid {pid}, parent {parent})"

    if event.category == "defender_config_change":
        setting = _clean_field(event.details.get("setting") or event.details.get("new_value") or "(unknown setting)")
        setting_value = _clean_field(event.details.get("setting_value") or "")
        if setting_value:
            return f"Defender setting changed: {setting} = {setting_value}"
        return f"Defender setting changed: {setting}"

    if event.category == "file_stream":
        target = _clean_field(event.details.get("target_file") or "(unknown file)")
        return f"File stream observed: {target}"

    if event.category == "dns_query":
        host = _clean_field(event.details.get("QueryName") or event.details.get("query_name") or "(unknown host)")
        base = f"DNS query recorded: {host}"
        if event.details.get("download_evidence_note") == "true":
            return f"{base} (matched by host name and time, not by process)"
        return base

    if event.category == "network_connect":
        host = _clean_field(event.details.get("DestinationHostname") or event.details.get("destination_hostname") or "(unknown host)")
        port = _clean_field(event.details.get("DestinationPort") or event.details.get("destination_port") or "(unknown port)")
        base = f"Network connect recorded: {host}:{port}"
        if event.details.get("download_evidence_note") == "true":
            return f"{base} (matched by host name and time, not by process)"
        return base

    if event.category == "registry_set":
        target = _clean_field(event.details.get("target_object") or "(unknown target)")
        return f"Registry value set: {target}"

    if event.category == "file_create":
        target = _clean_field(event.details.get("TargetFilename") or event.details.get("target_file") or "(unknown file)")
        return f"File created: {target}"

    return f"Recorded event: {event.category}"


def _clean(text: str) -> str:
    # Event-derived strings are attacker-controlled. We normalize control characters
    # and length so reports are safe to display to people or pass into downstream tooling/LLMs.
    normalized = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in text)
    normalized = " ".join(normalized.split())
    if len(normalized) <= 300:
        return normalized
    return normalized[:297] + "..."


def _clean_field(text: str, max_len: int = 300) -> str:
    cleaned = _clean(text)
    if len(cleaned) <= max_len:
        return cleaned
    if max_len <= 3:
        return cleaned[:max_len]
    return cleaned[: max_len - 3] + "..."


def _download_host(detection: Event) -> str | None:
    source_url = (detection.details.get("source_url") or "").strip()
    if not source_url:
        return None
    parsed = urlsplit(source_url)
    if not parsed.hostname:
        return None
    return parsed.hostname.lower()
