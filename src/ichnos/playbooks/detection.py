from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from ichnos.query.api import Query
from ichnos.sanitize import clean_text, normalize_image
from ichnos.schema.event import Event


@dataclass(frozen=True)
class TimelineEntry:
    timestamp: datetime
    source: str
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
    query.require_integrity()
    chain = query.detection_chain(detection)

    lineage = _build_lineage(query, chain.process)
    process_lineage = tuple(normalize_image(ev.image) or "<unknown image>" for ev in lineage)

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

    dns_evidence_count = 0
    network_groups: list[TimelineEntry] = []
    evidence_host = _download_host(detection)
    if chain.detection_events:
        first_detection = chain.detection_events[0]
        evidence_start = first_detection.timestamp - timedelta(seconds=120)
        # Store windows are [start, end); extend by one microsecond to include +30s.
        evidence_end = first_detection.timestamp + timedelta(seconds=30, microseconds=1)

        if evidence_host:
            dns_events = query.events_in_window(evidence_start, evidence_end, category="dns_query")
            for ev in dns_events:
                query_name = (ev.details.get("QueryName") or ev.details.get("query_name") or "").strip().lower()
                if query_name == evidence_host:
                    add_entry(_download_evidence_entry(ev))
                    dns_evidence_count += 1

        candidate_paths: set[str] = set()
        candidate_hashes: set[str] = set()
        path_hashes: dict[str, set[str]] = {}
        process_guids = {ev.process_guid for ev in lineage if ev.process_guid}
        for process in lineage:
            normalized = normalize_image(process.image)
            if normalized:
                path = normalized.casefold()
                candidate_paths.add(path)
                if process.file_hash:
                    path_hashes.setdefault(path, set()).add(process.file_hash.casefold())
                    candidate_hashes.add(process.file_hash.casefold())
            parent_image = normalize_image(process.parent_image)
            if parent_image:
                candidate_paths.add(parent_image.casefold())
        if chain.process is not None and chain.process.parent_image:
            parent_image = normalize_image(chain.process.parent_image)
            if parent_image:
                candidate_paths.add(parent_image.casefold())

        if candidate_paths or candidate_hashes or process_guids:
            net_events = query.events_in_window(
                evidence_start,
                evidence_end,
                category="network_connect",
            )
            matched: list[tuple[Event, str]] = []
            for ev in net_events:
                if ev.event_id in seen_entry_ids:
                    continue
                if ev.process_guid:
                    if ev.process_guid in process_guids:
                        matched.append((ev, "process instance"))
                    continue

                normalized = normalize_image(ev.image)
                event_path = normalized.casefold() if normalized else None
                event_hash = ev.file_hash.casefold() if ev.file_hash else None
                if event_path in candidate_paths:
                    known_hashes = path_hashes.get(event_path, set())
                    if event_hash and known_hashes and event_hash not in known_hashes:
                        continue
                    matched.append((ev, "full image path"))
                elif event_hash and event_hash in candidate_hashes:
                    matched.append((ev, "file hash"))
                elif normalized:
                    matching_paths = {
                        path
                        for path in candidate_paths
                        if _image_file_name(path).casefold() == _image_file_name(normalized).casefold()
                    }
                    if len(matching_paths) == 1:
                        known_hashes = path_hashes.get(next(iter(matching_paths)), set())
                        if event_hash and known_hashes and event_hash not in known_hashes:
                            continue
                        matched.append((ev, "program name and time"))
            network_groups = _network_activity_entries(matched)
            entries.extend(network_groups)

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

    has_network_evidence = bool(network_groups) or any(
        entry.kind == "network_connect" for entry in entries
    )
    if not has_network_evidence and (chain.process is not None or (evidence_host and dns_evidence_count == 0)):
        caveats.append(
            "No network event could be associated with the detected activity in the window (Sysmon only logs connections its configuration matches; records without a reliable identity or unique path are left unassociated)."
        )
    elif evidence_host and dns_evidence_count == 0:
        if has_network_evidence:
            caveats.append(
                "Connections are listed by destination address. Sysmon does not record which name was looked up, and a browser may resolve names itself, so the download host cannot be confirmed from these."
            )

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


def run_detection_playbooks(query: Query, start: datetime, end: datetime) -> list[Report]:
    detections = query.events_in_window(start, end, category="defender_detection")
    grouped: dict[str, list[Event]] = {}
    ungrouped: list[Event] = []
    for event in detections:
        detection_id = event.details.get("detection_id")
        if detection_id is None:
            ungrouped.append(event)
        else:
            grouped.setdefault(str(detection_id), []).append(event)

    groups = list(grouped.values()) + [[event] for event in ungrouped]
    groups.sort(key=lambda group: (min(event.timestamp for event in group), group[0].event_id))
    return [
        run_detection_playbook(query, min(group, key=lambda event: (event.timestamp, event.event_id)))
        for group in groups
    ]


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
        source=event.source,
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


def _image_file_name(image: str) -> str:
    return image.replace("/", "\\").rsplit("\\", 1)[-1]


def _network_activity_entries(events: list[tuple[Event, str]]) -> list[TimelineEntry]:
    groups: dict[tuple[str, str, str, str, str], list[tuple[Event, str]]] = {}
    for event, attribution in events:
        image_name = _image_file_name(event.image or "")
        image_path = normalize_image(event.image) or ""
        process_identity = event.process_guid or f"{image_path.casefold()}|{(event.file_hash or '').casefold()}"
        destination_ip = (
            event.details.get("DestinationIp")
            or event.details.get("destination_ip")
            or "(unknown ip)"
        )
        destination_port = (
            event.details.get("DestinationPort")
            or event.details.get("destination_port")
            or "(unknown port)"
        )
        group_key = (
            process_identity,
            attribution,
            image_name.casefold(),
            destination_ip,
            destination_port,
        )
        groups.setdefault(group_key, []).append((event, attribution))

    ranked = sorted(
        groups.items(),
        key=lambda item: (-len(item[1]), min(event.timestamp for event, _ in item[1])),
    )[:15]
    entries: list[TimelineEntry] = []
    for (_, attribution, _, destination_ip, destination_port), group in ranked:
        ordered = sorted((event for event, _ in group), key=lambda event: (event.timestamp, event.event_id))
        first, last = ordered[0], ordered[-1]
        image_name = _image_file_name(first.image or "") or "unknown program"
        attribution_label = {
            "process instance": "matched to the process instance",
            "full image path": "matched by full image path, not process instance",
            "file hash": "matched by file hash, not process instance",
            "program name and time": "matched by program name and time, not by process instance",
        }[attribution]
        summary = (
            f"Network: {_clean(image_name)} connected to {_clean(destination_ip)}:{_clean(destination_port)} "
            f"({len(ordered)} times, {first.timestamp.strftime('%H:%M:%S')} to {last.timestamp.strftime('%H:%M:%S')}) "
            f"({attribution_label})"
        )
        entries.append(
            TimelineEntry(
                timestamp=first.timestamp,
                source="sysmon",
                kind="network_activity",
                summary=_clean(summary),
                event_id=first.event_id,
            )
        )
    return entries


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
        image = _clean_field(normalize_image(event.image) or "(unknown image)")
        pid = "?" if event.pid is None else str(event.pid)
        parent = _clean_field(normalize_image(event.parent_image) or "(unknown parent)")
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
        host = _clean_field(
            event.details.get("DestinationHostname")
            or event.details.get("destination_hostname")
            or event.details.get("DestinationIp")
            or event.details.get("destination_ip")
            or "(unknown host)"
        )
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

    if event.category == "download_tag":
        target = _clean_field(event.details.get("target_file") or event.details.get("file_name") or "(unknown file)")
        host_url = _clean_field(event.details.get("host_url") or "")
        return f"Download tag observed: {target} ({host_url})" if host_url else f"Download tag observed: {target}"

    if event.category in {"wfp_connection", "wfp_listen"}:
        proto = _clean_field(event.details.get("protocol") or "")
        addr = _clean_field(event.details.get("dest_address") or event.details.get("source_address") or "(unknown)")
        port = _clean_field(event.details.get("dest_port") or event.details.get("source_port") or "")
        endpoint = f"{addr}:{port}" if port else addr
        return f"Filtering Platform {event.category}: {proto} {endpoint}".strip()

    if event.category == "tool_analysis":
        tool = _clean_field(event.details.get("tool_name") or "targeted_tool")
        target = _clean_field(event.details.get("file_name") or event.image or "(unknown)")
        return f"Targeted analysis ({tool}): {target}"

    return f"Recorded event: {event.category}"


def _clean(text: str) -> str:
    return clean_text(text)


def _clean_field(text: str, max_len: int = 300) -> str:
    return clean_text(text, max_len=max_len)


def _download_host(detection: Event) -> str | None:
    source_url = (detection.details.get("source_url") or "").strip()
    if not source_url:
        return None
    parsed = urlsplit(source_url)
    if not parsed.hostname:
        return None
    return parsed.hostname.lower()
