from __future__ import annotations

import re
from datetime import timedelta
from pathlib import PureWindowsPath
from typing import Callable, TypeAlias
from urllib.parse import urlsplit

from ichnos.coverage import CoverageReport
from ichnos.findings.baseline import is_routine
from ichnos.findings.facts import related_processes
from ichnos.findings.models import (
    Anchor,
    CheckRecord,
    CoverageStatus,
    Finding,
    FindingStrength,
    RuleResult,
)
from ichnos.playbooks.detection import _clean
from ichnos.query.api import Query
from ichnos.schema.event import Event

Rule: TypeAlias = Callable[[Query, Anchor, CoverageReport], RuleResult]

_FORBIDDEN = re.compile(
    r"malicious|attack|attacker|overrode|override|infected|compromised|virus|hacked|safe|clean",
    re.IGNORECASE,
)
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


def neutral_text(value: str) -> str:
    """Bound event text and keep report wording inside the neutral vocabulary."""
    return _FORBIDDEN.sub("recorded text", _clean(value))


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
        neutral_text(reason)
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
    safe_evidence = tuple(_clean(item) for item in evidence if item) or ("unknown event id",)
    return Finding(
        rule_id=rule_id,
        claim=neutral_text(claim),
        evidence=safe_evidence,
        strength=strength,
        benign_alternatives=tuple(neutral_text(item) for item in alternatives),
        required_sources=required,
        coverage_status=status,
        needed_followup=neutral_text(followup),
        routine_note=neutral_text(routine_note) if routine_note else None,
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
            checked=neutral_text(checked),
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
        action = next(
            (
                item.details.get("action")
                for item in detections
                if item.source_event_id in {1116, 1117} and item.details.get("action")
            ),
            "no action listed",
        )
        cited = tuple(
            item.event_id
            for item in detections
            if item.source_event_id in {1116, 1117}
        ) or (primary.event_id,)
        findings.append(_av_finding(primary, action, cited, coverage))
    else:
        detections = query.events_in_window(anchor.start, anchor.end, category="defender_detection")
        for event in detections:
            chain = query.detection_chain(event)
            cited = tuple(
                item.event_id
                for item in chain.detection_events
                if item.source_event_id in {1116, 1117}
            ) or (event.event_id,)
            action = next(
                (item.details.get("action") for item in chain.detection_events if item.source_event_id in {1116, 1117} and item.details.get("action")),
                "no action listed",
            )
            findings.append(_av_finding(event, action, cited, coverage))
    return _result("av_detection", "Checked Defender detection and action records in the anchor window.", findings, coverage, required)


def _av_finding(event: Event, action: str, evidence: tuple[str, ...], coverage: CoverageReport) -> Finding:
    status = _coverage_status(coverage, ("defender",))
    threat = event.details.get("threat_name") or event.details.get("detection_id") or "an unnamed item"
    return _finding(
        "av_detection",
        f"Defender detected {threat} and recorded action {action}",
        evidence,
        "strong",
        ("Test files such as EICAR are flagged on purpose.",),
        ("defender",),
        status,
        "Hash and review the quarantined file.",
    )


def download_source(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("zone_identifier", "defender")
    detections = [anchor.event] if anchor.kind == "detection" and anchor.event else []
    if not detections:
        detections = query.events_in_window(anchor.start, anchor.end, category="defender_detection")
    findings: list[Finding] = []
    consulted: list[str] = []
    for detection in detections:
        file_path = detection.details.get("file_path") or ""
        file_name = PureWindowsPath(file_path).name.casefold()
        urls: list[str] = []
        source_url = detection.details.get("source_url")
        if source_url:
            urls.append(_strip_url(source_url))
            consulted.append("Defender source URL")
        tags = query.events_in_window(anchor.start, anchor.end, category="download_tag")
        evidence_ids = [detection.event_id]
        for tag in tags:
            target = tag.details.get("target_file") or tag.details.get("file_name") or ""
            if file_name and PureWindowsPath(target).name.casefold() == file_name:
                evidence_ids.append(tag.event_id)
                consulted.append("matching download-tag records")
                for key in ("host_url", "referrer_url"):
                    if tag.details.get(key):
                        urls.append(_strip_url(tag.details[key]))
        urls = list(dict.fromkeys(url for url in urls if url))
        if urls:
            findings.append(
                _finding(
                    "download_source",
                    f"Recorded source URLs for {file_name or 'the detected file'}: {', '.join(urls)}.",
                    tuple(dict.fromkeys(evidence_ids)),
                    "weak",
                    ("A referrer shows a site, not necessarily the page the user was on.",),
                    required,
                    _coverage_status(coverage, required),
                    "Compare with the browser's own download history.",
                )
            )
    checked = "Consulted " + (", ".join(dict.fromkeys(consulted)) if consulted else "Defender source URLs and matching download-tag records") + "."
    return _result("download_source", checked, findings, coverage, required)


def threat_setting_changed(query: Query, anchor: Anchor, coverage: CoverageReport) -> RuleResult:
    required = ("defender",)
    detections = [anchor.event] if anchor.kind == "detection" and anchor.event else []
    if not detections:
        detections = query.events_in_window(anchor.start, anchor.end, category="defender_detection")
    findings: list[Finding] = []
    for detection in detections:
        threat_id = detection.details.get("threat_id")
        if not threat_id:
            continue
        settings = query.events_in_window(
            detection.timestamp,
            detection.timestamp + timedelta(minutes=10),
            category="defender_config_change",
        )
        matches = [
            event for event in settings
            if "ThreatIDDefaultAction" in (event.details.get("setting") or "")
            and threat_id.casefold() in (event.details.get("setting") or "").casefold()
        ]
        for event in matches:
            findings.append(
                _finding(
                    "threat_setting_changed",
                    "A Defender setting for this threat changed; the record names no user or process.",
                    (event.event_id, detection.event_id),
                    "weak",
                    ("A person using the Windows Security interface produces the same record.",),
                    required,
                    _coverage_status(coverage, required),
                    "Ask the user whether they chose to allow it.",
                )
            )
    return _result("threat_setting_changed", "Checked Defender setting records after the first detection.", findings, coverage, required)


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
        image_name = (event.image or related[0].image or "unknown program").replace("/", "\\").rsplit("\\", 1)[-1]
        target = event.details.get("target_object") or "(unknown target)"
        note = f"Matches routine activity: {routine.reason} (source: {routine.source})" if routine else None
        findings.append(
            _finding(
                "persistence_writes",
                f"Process {image_name} wrote the autostart-related key {target}",
                tuple(item.event_id for item in group),
                "weak" if routine else "strong",
                (),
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
                (),
                required,
                "partial",
                "Treat 'nothing found' for this period as unconfirmed.",
            )
        )
    return _result("recorder_gaps", "Checked Sysmon restart, drop and clear records near the anchor window.", findings, coverage, required)


def _strip_url(value: str) -> str:
    parsed = urlsplit(value)
    if not parsed.scheme or not parsed.netloc:
        return neutral_text(value)
    hostname = parsed.hostname or ""
    host = f"[{hostname}]" if ":" in hostname else hostname
    port = f":{parsed.port}" if parsed.port is not None else ""
    return neutral_text(parsed._replace(netloc=host + port, query="", fragment="").geturl())


RULES: list[Rule] = [
    av_detection,
    download_source,
    threat_setting_changed,
    persistence_writes,
    log_cleared,
    recorder_gaps,
]
