from __future__ import annotations

from datetime import timedelta
from pathlib import PureWindowsPath
from typing import Callable, Sequence, TypeAlias
from urllib.parse import urlsplit

from ichnos.coverage import CoverageReport
from ichnos.findings.baseline import burst_context, is_routine
from ichnos.findings.facts import group_event_bursts, related_processes
from ichnos.findings.models import (
    Anchor,
    CheckRecord,
    CoverageStatus,
    Finding,
    FindingStrength,
    RuleResult,
)
from ichnos.query.api import Query
from ichnos.sanitize import clean_text, normalize_image, strip_url_secrets
from ichnos.schema.event import Event

Rule: TypeAlias = Callable[[Query, Anchor, CoverageReport], RuleResult]

# This marker list is not verified as a complete inventory of persistence locations.
_PERSISTENCE_MARKERS = (
    r"\currentversion\run",
    r"\currentversion\runonce",
    r"\policies\explorer\run",
    r"\winlogon\shell",
    r"\winlogon\userinit",
    r"\winlogon\notify",
    "group policy\\scripts",
    r"\servicedll",
    "\\services\\",
    "bootexecute",
    "aedebug",
    "userinitmprlogonscript",
    "user shell folders\\startup",
)


def bound_text(value: str) -> str:
    """Apply display cleaning and caps without rewriting recorded evidence."""
    # Keep evidence faithful; tests guard Ichnos-authored wording separately.
    return clean_text(value)


def _coverage_status(coverage: CoverageReport, sources: tuple[str, ...]) -> CoverageStatus:
    statuses = {item.source: item.status for item in coverage.sources}
    relevant = [statuses.get(source, "unknown") for source in sources]
    if all(status == "covered" for status in relevant):
        return "covered"
    if "unknown" in relevant:
        return "unknown"
    return "partial"


def _reasons(coverage: CoverageReport, sources: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(
        bound_text(reason)
        for item in coverage.sources
        if item.source in sources and item.status != "covered"
        for reason in item.reasons
    )


def _finding(
    rule_id: str,
    claim: str,
    evidence: tuple[str, ...],
    strength: FindingStrength,
    alternatives: tuple[str, ...],
    required: tuple[str, ...],
    status: CoverageStatus,
    followup: str,
    routine_note: str | None = None,
) -> Finding:
    # Every finding must point to at least one record, even if an ID is malformed.
    safe_evidence = tuple(bound_text(item) for item in evidence if item) or ("unknown event id",)
    return Finding(
        rule_id=rule_id,
        claim=bound_text(claim),
        evidence=safe_evidence,
        strength=strength,
        benign_alternatives=tuple(bound_text(item) for item in alternatives),
        required_sources=required,
        coverage_status=status,
        needed_followup=bound_text(followup),
        routine_note=bound_text(routine_note or (
            "Routine user, installer, update, or administrative activity can produce similar records."
        )),
    )


def _result(
    rule_id: str,
    checked: str,
    findings: list[Finding],
    coverage: CoverageReport,
    required: tuple[str, ...],
) -> RuleResult:
    status = _coverage_status(coverage, required)
    if not findings and status != "covered":
        checked += " Could not confirm absence because the required source coverage is " + status + "."
    return RuleResult(
        findings=tuple(findings),
        check=CheckRecord(
            rule_id=rule_id,
            checked=bound_text(checked),
            found=len(findings),
            coverage_status=status,
            coverage_reasons=_reasons(coverage, required),
        ),
    )


def av_detection(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("defender",)
    detections: list[Event] = []
    findings: list[Finding] = []
    if anchor.kind == "detection" and anchor.event is not None:
        detections = list(query.detection_chain(anchor.event).detection_events)
        primary = anchor.event
        action = _recorded_defender_action(detections)
        cited = tuple(
            item.event_id
            for item in detections
            if item.source_event_id in {1116, 1117}
        ) or (primary.event_id,)
        findings.append(_av_finding(primary, action, cited, coverage))
    else:
        detections = query.events_in_window(anchor.start, anchor.end, category="defender_detection")
        seen_pairs: set[tuple[str, ...]] = set()
        for event in detections:
            chain = query.detection_chain(event)
            cited = tuple(
                item.event_id
                for item in chain.detection_events
                if item.source_event_id in {1116, 1117}
            ) or (event.event_id,)
            pair_key = tuple(sorted(set(cited)))
            if pair_key in seen_pairs:
                continue
            seen_pairs.add(pair_key)
            action = _recorded_defender_action(chain.detection_events)
            findings.append(_av_finding(event, action, cited, coverage))
    return _result("av_detection", "Checked Defender detection and action records in the anchor window.", findings, coverage, required)


def _recorded_defender_action(events: Sequence[Event]) -> str:
    for event_id in (1117, 1116):
        for event in events:
            action = event.details.get("action")
            if event.source_event_id == event_id and action:
                return action
    return "no action listed"


def _av_finding(event: Event, action: str, evidence: tuple[str, ...], coverage: CoverageReport) -> Finding:
    status = _coverage_status(coverage, ("defender",))
    threat = event.details.get("threat_name") or event.details.get("detection_id") or "an unnamed item"
    action_cf = action.casefold()
    if "quarantin" in action_cf:
        followup = "Verify Defender's recorded quarantine action and the file hash."
    elif "allow" in action_cf:
        followup = "Review Defender's recorded Allow action and verify the file hash before further action."
    else:
        followup = "Review Defender's recorded action and verify the file hash."
    return _finding(
        "av_detection",
        f"Defender detected {threat}; recorded action: {action}",
        evidence,
        "strong",
        ("Test files such as EICAR are flagged on purpose.",),
        ("defender",),
        status,
        followup,
    )


def download_source(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("zone_identifier", "defender")
    detections = [anchor.event] if anchor.kind == "detection" and anchor.event else []
    if not detections and anchor.kind == "window":
        detections = query.events_in_window(anchor.start, anchor.end, category="defender_detection")
    findings: list[Finding] = []
    consulted: list[str] = []
    cited_tag_ids: set[str] = set()
    tags = [
        *query.events_in_window(anchor.start, anchor.end, category="download_tag"),
        *query.events_in_window(anchor.start, anchor.end, category="file_stream"),
    ]
    for detection in detections:
        file_path = detection.details.get("file_path") or ""
        file_name = PureWindowsPath(file_path).name
        file_name_key = file_name.casefold()
        urls: list[str] = []
        source_url = detection.details.get("source_url")
        if source_url:
            url = _download_source_url(source_url)
            if url:
                urls.append(url)
            consulted.append("Defender source URL")
        evidence_ids = [detection.event_id]
        for tag in tags:
            target = tag.details.get("target_file") or tag.details.get("file_name") or ""
            if file_name_key and PureWindowsPath(target).name.casefold() == file_name_key:
                evidence_ids.append(tag.event_id)
                cited_tag_ids.add(tag.event_id)
                consulted.append("matching download-tag records")
                for key in ("host_url", "referrer_url"):
                    if tag.details.get(key):
                        url = _download_source_url(tag.details[key])
                        if url:
                            urls.append(url)
        urls = list(dict.fromkeys(url for url in urls if url))
        if urls:
            findings.append(
                _finding(
                    "download_source",
                    f"Weak download-source context for {file_name or 'the detected file'} "
                    f"(not confirmed provenance): {', '.join(urls)}.",
                    tuple(dict.fromkeys(evidence_ids)),
                    "weak",
                    ("A referrer shows a site, not necessarily the page the user was on.",),
                    required,
                    _coverage_status(coverage, required),
                    "Compare with the browser's own download history.",
                )
            )

    target_name_cf = PureWindowsPath(anchor.target).name.casefold() if anchor.kind == "file" and anchor.target else ""
    by_file: dict[str, list[Event]] = {}
    for tag in tags:
        if tag.event_id in cited_tag_ids:
            continue
        target = tag.details.get("target_file") or tag.details.get("file_name") or ""
        name = PureWindowsPath(target).name if target else ""
        if target_name_cf and name.casefold() != target_name_cf:
            continue
        if any(_download_source_url(tag.details.get(key) or "") for key in ("host_url", "referrer_url")):
            by_file.setdefault(name.casefold() or tag.event_id, []).append(tag)

    for group in by_file.values():
        urls = []
        for item in group:
            for key in ("host_url", "referrer_url"):
                if item.details.get(key):
                    url = _download_source_url(item.details[key])
                    if url:
                        urls.append(url)
        urls = list(dict.fromkeys(url for url in urls if url))
        if not urls:
            continue
        first_target = group[0].details.get("target_file") or group[0].details.get("file_name") or "downloaded file"
        file_name = PureWindowsPath(first_target).name or first_target
        consulted.append("download-tag and file-stream records")
        findings.append(
            _finding(
                "download_source",
                f"Weak download-source context for {file_name} (not confirmed provenance): {', '.join(urls)}.",
                tuple(item.event_id for item in group),
                "weak",
                ("A download tag can come from any browser or tool and can be removed after download.",),
                ("zone_identifier",),
                _coverage_status(coverage, ("zone_identifier",)),
                "Verify the file hash and compare with browser download history if needed.",
            )
        )

    checked = "Consulted " + (", ".join(dict.fromkeys(consulted)) if consulted else "Defender source URLs and matching download-tag records") + "."
    return _result("download_source", checked, findings, coverage, required)


def browser_history_downloads(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("chromium_history",)
    records = query.events_in_window(anchor.start, anchor.end, category="browser_download")
    if anchor.kind == "file" and anchor.target:
        target_name = PureWindowsPath(anchor.target).name.casefold()
        records = [
            event for event in records
            if str(event.details.get("file_name") or "").casefold() == target_name
        ]

    findings: list[Finding] = []
    for event in records:
        file_name = clean_text(str(event.details.get("file_name") or "unnamed file"), max_len=260)
        urls = event.details.get("url_chain")
        first_host = ""
        if isinstance(urls, list):
            for candidate in urls:
                if not isinstance(candidate, str):
                    continue
                cleaned, _ = strip_url_secrets(candidate)
                try:
                    first_host = urlsplit(cleaned).hostname or ""
                except ValueError:
                    first_host = ""
                if first_host:
                    break
        source_note = f" from {clean_text(first_host, max_len=255)}" if first_host else ""
        findings.append(
            _finding(
                "browser_history_downloads",
                f"Copied Chromium history recorded a download for {file_name}{source_note}; "
                "history may be incomplete or cleared and does not prove successful completion or execution.",
                (event.event_id,),
                "weak",
                ("The record may be partial, and a download record does not establish that the file ran.",),
                required,
                _coverage_status(coverage, required),
                "Compare with download tags, Defender records, and the named file's hash.",
            )
        )
    return _result(
        "browser_history_downloads",
        "Checked imported Chromium download records; browsing visits are intentionally not collected.",
        findings,
        coverage,
        required,
    )


def threat_setting_changed(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("defender",)
    detections = [anchor.event] if anchor.kind == "detection" and anchor.event else []
    if not detections:
        detections = [
            event for event in query.events_for_source("defender", anchor.start, anchor.end)
            if event.category == "defender_detection"
        ]
    findings: list[Finding] = []
    for detection in detections:
        threat_id = detection.details.get("threat_id")
        if not threat_id:
            continue
        settings = [
            event for event in query.events_for_source(
                "defender",
                detection.timestamp,
                detection.timestamp + timedelta(minutes=10),
            )
            if event.category == "defender_config_change" and event.source_event_id == 5007
        ]
        matches = [
            event for event in settings
            if "ThreatIDDefaultAction" in (event.details.get("setting") or "")
            and threat_id.casefold() in (event.details.get("setting") or "").casefold()
        ]
        for group in group_event_bursts(matches):
            event = group.first_seen
            nearby = [
                candidate
                for candidate in query.events_for_source(
                    "defender",
                    group.last_seen.timestamp - timedelta(seconds=1),
                    group.last_seen.timestamp + timedelta(microseconds=1),
                )
                if candidate.category == "defender_config_change" and candidate.source_event_id == 5007
            ]
            context = burst_context(nearby)
            context_ids: tuple[str, ...] = ()
            routine_note = None
            if context is not None:
                entry, context_ids = context
                routine_note = (
                    "This context does not establish that the change was benign. "
                    f"Matches a documented high-rate context: {entry.reason} "
                    f"(source: {entry.source}; observed {entry.added}). "
                    f"Benign alternatives: {'; '.join(entry.benign_alternatives)}"
                )
            findings.append(
                _finding(
                    "threat_setting_changed",
                    "A Defender setting for this threat changed; the record names no user or process.",
                    tuple(dict.fromkeys((*group.event_ids, detection.event_id, *context_ids))),
                    "weak",
                    ("A person using the Windows Security interface produces the same record.",),
                    required,
                    _coverage_status(coverage, required),
                    "Ask the user whether they chose to allow it.",
                    routine_note,
                )
            )
    return _result("threat_setting_changed", "Checked Defender setting records after the first detection.", findings, coverage, required)


def powershell_script_blocks(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("powershell_operational",)
    events = [
        event for event in query.events_for_source(
            "powershell_operational", anchor.start, anchor.end,
        )
        if event.category == "powershell_script_block" and event.source_event_id == 4104
    ]
    findings: list[Finding] = []
    for group in group_event_bursts(events):
        event = group.first_seen
        script_path = event.details.get("path")
        script_name = PureWindowsPath(script_path).name if isinstance(script_path, str) else ""
        length = event.details.get("script_text_length")
        label = f" for {bound_text(script_name)}" if script_name else ""
        length_note = f" ({bound_text(str(length))} characters)" if length else ""
        findings.append(
            _finding(
                "powershell_script_blocks",
                f"PowerShell recorded a script block{label}{length_note}; this rule does not classify its contents.",
                group.event_ids,
                "weak",
                (
                    "Interactive administration, software installation, and scheduled automation can generate script blocks.",
                ),
                required,
                _coverage_status(coverage, required),
                "Review the bounded script-block evidence and its process context locally.",
                "A recorded script block is not, by itself, evidence of unusual or harmful behavior.",
            )
        )
    return _result(
        "powershell_script_blocks",
        "Checked bounded PowerShell 4104 script-block records; content is not classified by this rule.",
        findings,
        coverage,
        required,
    )


def account_changes(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("windows_security",)
    categories = {
        "security_account_create": (4720, "account creation"),
        "security_group_member_add": (4732, "group membership addition"),
    }
    events = [
        event
        for event in query.events_for_source("windows_security", anchor.start, anchor.end)
        if event.category in categories
        and event.source_event_id == categories[event.category][0]
    ]
    findings: list[Finding] = []
    for group in group_event_bursts(events):
        event = group.first_seen
        category = categories.get(event.category, (event.source_event_id, "account change"))[1]
        target = (
            event.details.get("targetusername")
            or event.details.get("membername")
            or event.user
            or "an unnamed account"
        )
        domain = event.details.get("targetdomainname")
        account = f"{domain}\\{target}" if domain and domain != "-" else str(target)
        count_note = f" across {group.count} records" if group.count > 1 else ""
        findings.append(
            _finding(
                "account_changes",
                f"Windows recorded {category}{count_note} for {bound_text(account)}; the normalized user field is not assumed to identify the actor.",
                group.event_ids,
                "weak",
                (
                    "Approved account provisioning or group maintenance can produce the same records.",
                ),
                required,
                _coverage_status(coverage, required),
                "Confirm the initiating account, target SID, group, and change authorization in the original event.",
                "Routine administration and user onboarding can create accounts or change group membership.",
            )
        )
    return _result(
        "account_changes",
        "Checked selected Windows Security account-creation and group-membership records.",
        findings,
        coverage,
        required,
    )


def persistence_writes(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("sysmon",)
    related = related_processes(query, anchor)
    process_ids = {event.process_guid for event in related if event.process_guid}
    starts = anchor.start - timedelta(seconds=60)
    ends = anchor.end + timedelta(seconds=600)
    events = query.events_in_window(starts, ends, category="registry_set")
    matching = [
        event for event in events
        if event.process_guid in process_ids
        and any(marker.casefold() in (event.details.get("target_object") or "").casefold() for marker in _PERSISTENCE_MARKERS)
    ]
    by_target: dict[str, list[Event]] = {}
    for event in matching:
        target = event.details.get("target_object") or "(unknown target)"
        by_target.setdefault(target.casefold(), []).append(event)
    findings: list[Finding] = []
    for group in sorted(by_target.values(), key=lambda values: (values[0].timestamp, values[0].event_id))[:10]:
        event = min(group, key=lambda item: (item.timestamp, item.event_id))
        routine = is_routine(event)
        raw_image = normalize_image(event.image) or normalize_image(related[0].image) or "unknown program"
        image_name = raw_image.replace("/", "\\").rsplit("\\", 1)[-1]
        target = event.details.get("target_object") or "(unknown target)"
        note = (
            f"Matches routine activity: {routine.reason} "
            f"(source: {routine.source}; observed {routine.added}). "
            f"Benign alternatives include: {'; '.join(routine.benign_alternatives)}"
            if routine
            else None
        )
        findings.append(
            _finding(
                "persistence_writes",
                f"Process {image_name} wrote the autostart-related key {target}",
                tuple(item.event_id for item in group),
                "weak" if routine else "strong",
                ("Installers, software updates, and user-selected startup settings can write autostart keys.",),
                required,
                _coverage_status(coverage, required),
                "Check the value and whether the program still exists.",
                note,
            )
        )
    return _result("persistence_writes", "Checked related process registry writes for autostart-related targets.", findings, coverage, required)


def log_cleared(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("windows_eventlog",)
    events = query.events_in_window(anchor.start, anchor.end, category="log_cleared")
    findings: list[Finding] = []
    status = _coverage_status(coverage, required)
    for event in events:
        channel = event.details.get("cleared_channel") or "unknown"
        user = event.user or "unknown account"
        process = query.process_for_log_clear(event)
        process_name = process.image.replace("/", "\\").rsplit("\\", 1)[-1] if process and process.image else None
        through = f" through {process_name}" if process_name else ""
        findings.append(
            _finding(
                "log_cleared",
                f"The {channel} log was cleared by account {user}{through}",
                (event.event_id,) + ((process.event_id,) if process else ()),
                "strong",
                ("Administrators clear logs during maintenance.",),
                required,
                status,
                "Ask who ran it and why.",
            )
        )
    return _result("log_cleared", "Checked Windows event-log clear records in the anchor window.", findings, coverage, required)


def recorder_gaps(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("sysmon",)
    source = next((item for item in coverage.sources if item.source == "sysmon"), None)
    events = [
        event for event in (source.events_of_interest if source else ())
        if anchor.start <= event.timestamp <= anchor.end
    ]
    findings: list[Finding] = []
    for event in events:
        if event.category == "sensor_state":
            reason = "Sysmon service started"
        elif event.category == "sensor_health":
            error_id = event.details.get("sysmon_error_id") or "unknown"
            reason = "Sysmon reported dropped events" if error_id == "QUEUE" else f"Sysmon reported a sensor error ({error_id})"
        else:
            reason = f"The {event.details.get('cleared_channel') or 'Sysmon'} event log was cleared"
        time_text = event.timestamp.strftime("%H:%M:%S UTC")
        findings.append(
            _finding(
                "recorder_gaps",
                f"The recorder was interrupted at {time_text}: {reason}",
                (event.event_id,),
                "weak",
                ("Service restarts, administrator actions, and system load can explain a recorder interruption or queue drop.",),
                required,
                "partial",
                "Treat 'nothing found' for this period as unconfirmed.",
            )
        )
    return _result("recorder_gaps", "Checked Sysmon restart, drop and clear records near the anchor window.", findings, coverage, required)


def process_activity(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("sysmon",)
    related = related_processes(query, anchor)[:15]
    findings: list[Finding] = []
    status = _coverage_status(coverage, required)
    if related:
        evidence: list[str] = []
        labels: list[str] = []
        routine_matches: list[str] = []
        missing_termination = 0
        for proc in related:
            evidence.append(proc.event_id)
            img = normalize_image(proc.image)
            name = PureWindowsPath(img).name if img else "unknown program"
            end_event = query.process_end(proc.process_guid) if proc.process_guid else None
            if end_event is not None:
                evidence.append(end_event.event_id)
                labels.append(f"{name} (ended)")
            else:
                missing_termination += 1
                labels.append(name)
            routine = is_routine(proc)
            if routine is not None:
                routine_matches.append(
                    f"{routine.reason} (source: {routine.source}; observed {routine.added}). "
                    f"Benign alternatives include: {'; '.join(routine.benign_alternatives)}"
                )
        extra = (
            " No termination event was recorded for at least one process (it may still be running or termination was not logged)."
            if missing_termination
            else ""
        )
        routine_note = f"Matches routine activity: {routine_matches[0]}" if len(routine_matches) == len(related) else None
        findings.append(
            _finding(
                "process_activity",
                f"Recorded processes in anchor scope: {', '.join(dict.fromkeys(labels))}.{extra}",
                tuple(dict.fromkeys(evidence)),
                "weak",
                ("Normal user-initiated programs and installers produce process-creation records.",),
                required,
                status,
                "Check parent lineage and whether any unfamiliar process is still active via a live snapshot.",
                routine_note,
            )
        )
    return _result("process_activity", "Checked recorded process creation and termination events (Step B).", findings, coverage, required)


def network_activity(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("sysmon",)
    net_start = anchor.start - timedelta(seconds=60)
    net_end = anchor.end + timedelta(seconds=120)
    related = related_processes(query, anchor)
    guids = {proc.process_guid for proc in related if proc.process_guid}
    related_paths: dict[str, set[str]] = {}
    path_hashes: dict[str, set[str]] = {}
    related_hashes: set[str] = set()
    for process in related:
        image = normalize_image(process.image)
        if image:
            image_path = image.casefold()
            related_paths.setdefault(PureWindowsPath(image).name.casefold(), set()).add(image_path)
            if process.file_hash:
                path_hashes.setdefault(image_path, set()).add(process.file_hash.casefold())
        parent_image = normalize_image(process.parent_image)
        if parent_image:
            related_paths.setdefault(PureWindowsPath(parent_image).name.casefold(), set()).add(
                parent_image.casefold()
            )
        if process.file_hash:
            related_hashes.add(process.file_hash.casefold())

    network_categories = {"network_connect", "dns_query", "wfp_connection", "wfp_listen"}
    candidates = query.events_in_window(net_start, net_end)
    attribution: dict[str, str] = {}
    matched: dict[str, Event] = {}
    for event in candidates:
        if event.category not in network_categories:
            continue
        if event.process_guid:
            if event.process_guid in guids:
                matched[event.event_id] = event
                attribution[event.event_id] = "process instance"
            continue

        image = normalize_image(event.image)
        image_path = image.casefold() if image else None
        image_name = PureWindowsPath(image).name.casefold() if image else ""
        event_hash = event.file_hash.casefold() if event.file_hash else None
        known_paths = related_paths.get(image_name, set())
        if image_path and image_path in known_paths:
            known_hashes = path_hashes.get(image_path, set())
            if event_hash and known_hashes and event_hash not in known_hashes:
                continue
            matched[event.event_id] = event
            attribution[event.event_id] = "full image path"
        elif event_hash and event_hash in related_hashes:
            matched[event.event_id] = event
            attribution[event.event_id] = "file hash"
        elif len(known_paths) == 1:
            known_hashes = path_hashes.get(next(iter(known_paths)), set())
            if event_hash and known_hashes and event_hash not in known_hashes:
                continue
            matched[event.event_id] = event
            attribution[event.event_id] = "program name and time"

    if anchor.kind == "window" or not related:
        for event in query.events_in_window(anchor.start, anchor.end):
            if event.category in network_categories:
                matched.setdefault(event.event_id, event)
                attribution.setdefault(event.event_id, "time window only")

    groups = group_event_bursts(
        sorted(matched.values(), key=lambda ev: (ev.timestamp, ev.event_id)),
        window_seconds=1.0,
    )[:15]
    findings: list[Finding] = []
    if groups:
        events_by_id = {event.event_id: event for event in matched.values()}
        destinations: list[str] = []
        has_wfp = False
        attribution_counts: dict[str, int] = {}
        evidence: list[str] = []
        for group in groups:
            ev = group.first_seen
            evidence.extend(group.event_ids)
            mode = attribution.get(ev.event_id, "time window only")
            attribution_counts[mode] = attribution_counts.get(mode, 0) + 1
            if any(
                events_by_id[event_id].category in {"wfp_connection", "wfp_listen"}
                for event_id in group.event_ids
            ):
                has_wfp = True
            dest = (
                ev.details.get("DestinationHostname")
                or ev.details.get("DestinationIp")
                or ev.details.get("QueryName")
                or ev.details.get("dest_address")
                or ev.details.get("source_address")
            )
            port = ev.details.get("DestinationPort") or ev.details.get("dest_port") or ev.details.get("source_port")
            if dest:
                destinations.append(f"{dest}:{port}" if port else str(dest))
        dest_text = ", ".join(list(dict.fromkeys(destinations))[:8]) or "recorded endpoints"
        wfp_note = " Includes Security Filtering Platform (5156/5154) metadata." if has_wfp else ""
        attribution_text = "; ".join(
            f"{count} {mode}{' matches' if count != 1 else ' match'}"
            + (
                ", not confirmed to a process instance"
                if mode != "process instance"
                else ""
            )
            for mode, count in attribution_counts.items()
        )
        findings.append(
            _finding(
                "network_activity",
                f"Recorded network or DNS activity involving {dest_text}. Attribution: {attribution_text}.{wfp_note} "
                "Destination hostnames can be reverse lookups. Counts group exact records within 1.0-second bursts; "
                f"all {len(evidence)} event references are retained.",
                tuple(dict.fromkeys(evidence)),
                "weak",
                ("Browsers, updaters, and background services contact servers routinely.",),
                required,
                _coverage_status(coverage, required),
                "Compare destinations with known download URLs or inspect live connections with an opt-in snapshot.",
            )
        )
    return _result("network_activity", "Checked Sysmon network/DNS and Security WFP records (Step C).", findings, coverage, required)


def system_changes(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = (
        "sysmon",
        "windows_services",
        "scheduled_tasks",
        "windows_security",
        "windows_system",
    )
    related = related_processes(query, anchor)
    guids = {proc.process_guid for proc in related if proc.process_guid}
    end = anchor.end + timedelta(seconds=600)

    file_events = [
        ev for ev in query.events_in_window(anchor.start, end, category="file_create")
        if (not guids and anchor.kind == "window") or ev.process_guid in guids
    ][:15]
    service_events = [
        event
        for category in ("service_entry", "security_service_install", "system_service_install")
        for event in query.events_in_window(anchor.start, anchor.end, category=category)
    ][:15]
    task_events = [
        event
        for category in ("scheduled_task", "security_task_create")
        for event in query.events_in_window(anchor.start, anchor.end, category=category)
    ][:15]

    findings: list[Finding] = []
    if file_events:
        names = [PureWindowsPath(ev.details.get("TargetFilename") or ev.details.get("target_file") or "file").name for ev in file_events]
        findings.append(
            _finding(
                "system_changes",
                f"Recorded file creations in anchor scope: {', '.join(list(dict.fromkeys(names))[:8])}.",
                tuple(ev.event_id for ev in file_events),
                "weak",
                ("Installers, browsers, and updaters write files during normal use.",),
                ("sysmon",),
                _coverage_status(coverage, ("sysmon",)),
                "Review file locations and hashes for unexpected executables.",
            )
        )
    if service_events or task_events:
        combined = [*service_events, *task_events]
        source_requirements = tuple(
            source
            for present, source in (
                (
                    any(event.category == "service_entry" for event in service_events),
                    "windows_services",
                ),
                (
                    any(event.category == "scheduled_task" for event in task_events),
                    "scheduled_tasks",
                ),
                (
                    any(event.category == "security_service_install" or event.category == "security_task_create" for event in combined),
                    "windows_security",
                ),
                (
                    any(event.category == "system_service_install" for event in combined),
                    "windows_system",
                ),
            )
            if present
        )
        labels = [
            ev.details.get("service_name")
            or ev.details.get("task_name")
            or ev.details.get("servicename")
            or ev.details.get("taskname")
            or ev.category
            for ev in combined
        ]
        findings.append(
            _finding(
                "system_changes",
                f"Recorded services or scheduled tasks: {', '.join(list(dict.fromkeys(str(x) for x in labels))[:8])}.",
                tuple(ev.event_id for ev in combined[:15]),
                "weak",
                ("Standard OS updates and installed software register services and scheduled tasks.",),
                source_requirements,
                _coverage_status(coverage, source_requirements),
                "Verify the registered executable paths and trigger accounts.",
            )
        )
    return _result("system_changes", "Checked recorded file creations, services, and scheduled tasks (Step D).", findings, coverage, required)


def targeted_analysis_results(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required: tuple[str, ...] = ()
    matches: dict[str, Event] = {}
    for ev in query.events_in_window(anchor.start, anchor.end, category="tool_analysis"):
        matches[ev.event_id] = ev

    target_file = None
    if anchor.kind == "detection" and anchor.event is not None:
        target_file = anchor.event.details.get("file_path")
    elif anchor.kind == "file":
        target_file = anchor.target
    if isinstance(target_file, str) and target_file.strip():
        for ev in query.events_for_file(path=target_file):
            if ev.category == "tool_analysis":
                matches[ev.event_id] = ev

    findings: list[Finding] = []
    ordered = sorted(matches.values(), key=lambda ev: (ev.timestamp, ev.event_id))[:15]
    for ev in ordered:
        tool_name = str(ev.details.get("tool_name") or "targeted_tool")
        file_name = str(ev.details.get("file_name") or ev.image or "named file")
        file_name = PureWindowsPath(file_name).name or file_name
        input_hash = str(ev.details.get("input_hash") or ev.file_hash or "")
        hash_short = input_hash[:12] if input_hash else "unknown"
        if tool_name == "signature_check":
            sig_status = str(ev.details.get("signature_status") or "unknown")
            signer = ev.details.get("signer_subject")
            signer_note = f" ({signer})" if signer else ""
            claim = f"Targeted signature check on {file_name} (sha256:{hash_short}...): {sig_status}{signer_note}."
        elif tool_name == "yara_scan":
            count = ev.details.get("match_count", 0)
            claim = f"Targeted YARA scan on {file_name} (sha256:{hash_short}...): {count} rule match(es)."
        elif tool_name == "file_metadata":
            metadata = ev.details.get("metadata")
            format_name = (
                str(metadata.get("format") or "unknown")
                if isinstance(metadata, dict)
                else "unknown"
            )
            claim = f"Targeted {format_name} metadata inspection on {file_name} (sha256:{hash_short}...)."
        else:
            claim = f"Targeted file hash for {file_name}: sha256:{hash_short}...."
        findings.append(
            _finding(
                "targeted_analysis_results",
                claim,
                (ev.event_id,),
                "weak",
                ("Metadata is contextual; a valid signature or empty YARA result does not establish a file is benign, and unsigned files can be legitimate.",),
                ("targeted_analysis",),
                _coverage_status(coverage, ("targeted_analysis",)),
                "Compare the file hash, signature, and metadata with expected software sources.",
            )
        )
    return _result(
        "targeted_analysis_results",
        "Checked stored L2 targeted analysis results (hash, signature, YARA, metadata).",
        findings,
        coverage,
        required,
    )


def _strip_url(value: str) -> str:
    cleaned, _ = strip_url_secrets(value)
    return bound_text(cleaned)


def _download_source_url(value: str) -> str:
    if value.strip().casefold() == "about:internet":
        return ""
    return _strip_url(value)


RULES: list[Rule] = [
    av_detection,
    download_source,
    threat_setting_changed,
    persistence_writes,
    log_cleared,
    recorder_gaps,
    process_activity,
    network_activity,
    system_changes,
    targeted_analysis_results,
    powershell_script_blocks,
    account_changes,
    browser_history_downloads,
]
