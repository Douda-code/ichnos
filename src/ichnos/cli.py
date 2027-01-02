from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Sequence

from ichnos.ai import ProviderUnavailable, UnavailableProvider, ask as ask_ai, build_ai_context
from ichnos.config import Settings, load_settings
from ichnos.coverage import coverage_for_window
from ichnos.findings.facts import build_evidence_facts
from ichnos.findings.engine import run_investigation
from ichnos.findings.models import Anchor, Finding
from ichnos.findings.render import render_investigation
from ichnos.ingest import IngestReport, ingest_all
from ichnos.integrity import read_key_file
from ichnos.offline_bundle import create_bundle, require_verified_bundle
from ichnos.offline_ingest import parse_offline_bundle, supported_parser_versions
from ichnos.playbooks.detection import (
    _clean,
    _entry_from_event,
    render_report,
    run_detection_playbook,
    run_detection_playbooks,
)
from ichnos.protocol import MAX_PROTOCOL_HOURS, PROTOCOLS, ProtocolResult, run_regular_protocol
from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.tools.registry import TOOLS
from ichnos.tools.runner import call_tool


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError(message)


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _protocol_hours(value: str) -> int:
    number = _positive_int(value)
    if number > MAX_PROTOCOL_HOURS:
        raise argparse.ArgumentTypeError(f"must not exceed {MAX_PROTOCOL_HOURS} hours")
    return number


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite database path")
    parser.add_argument("--config", default=argparse.SUPPRESS, help="TOML settings file")


def _parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(prog="ichnos", description="Local Windows event investigation tools")
    parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite database path")
    parser.add_argument("--config", default=argparse.SUPPRESS, help="TOML settings file")
    parser.add_argument("--coverage-days", type=_positive_int, default=argparse.SUPPRESS, help="coverage lookback window in days")
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_ArgumentParser)

    collect = commands.add_parser("collect", help="collect enabled local evidence")
    _add_common_options(collect)

    report = commands.add_parser("report", help="render Defender detection reports")
    _add_common_options(report)
    report.add_argument("--days", type=_positive_int, default=7, help="lookback window in days (default: 7)")

    investigate = commands.add_parser("investigate", help="run deterministic evidence findings")
    _add_common_options(investigate)
    investigate.add_argument("--days", type=_positive_int, default=7, help="lookback window in days (default: 7)")
    investigate.add_argument(
        "--timeline",
        action="store_true",
        help="also print the chronological timeline of recorded events",
    )

    run = commands.add_parser(
        "run",
        help="collect configured local evidence and run deterministic checks",
        description=(
            "Run the standard evidence check. Collection is included; no separate 'ichnos collect' step is needed. "
            "Default output shows up to two main findings, relevant coverage, and one next action. "
            "Use --json for the complete versioned result, including secondary findings and detailed checks."
        ),
    )
    _add_common_options(run)
    run.add_argument(
        "--hours",
        type=_protocol_hours,
        default=PROTOCOLS["regular"].default_hours,
        help=f"UTC lookback window in hours (default: {PROTOCOLS['regular'].default_hours}; maximum: {MAX_PROTOCOL_HOURS})",
    )
    run.add_argument(
        "--json",
        action="store_true",
        help="print the complete versioned JSON result, including full event IDs, instead of the concise summary",
    )

    protocol = commands.add_parser(
        "protocol",
        help="list deterministic evidence protocol stages for debugging",
    )
    protocol_commands = protocol.add_subparsers(dest="protocol_action", required=True, parser_class=_ArgumentParser)
    protocol_list = protocol_commands.add_parser("list", help="list protocol stages and internal subprotocols")
    _add_common_options(protocol_list)

    ask = commands.add_parser(
        "ask",
        help="ask about bounded local findings (provider currently unavailable)",
        description="Opt-in AI analysis over bounded, redacted local findings; no provider or network is configured.",
    )
    _add_common_options(ask)
    ask.add_argument("question", help="question to ask about recent local findings")
    ask.add_argument("--days", type=_positive_int, default=7, help="lookback window in days (default: 7)")
    ask.add_argument(
        "--allow-ai",
        action="store_true",
        help="explicitly opt in to provider processing (no provider is configured by default)",
    )

    status = commands.add_parser("status", help="summarize the local event database")
    _add_common_options(status)
    status.add_argument(
        "--coverage-days",
        type=_positive_int,
        default=argparse.SUPPRESS,
        help="coverage lookback window in days (default: 7)",
    )

    tools_command = commands.add_parser("tools", help="list registered tools and permission requirements")
    _add_common_options(tools_command)

    audit = commands.add_parser("audit", help="show recent tool-call audit records")
    _add_common_options(audit)
    audit.add_argument("--limit", type=_positive_int, default=20, help="number of audit records to show (default: 20)")

    snapshot = commands.add_parser("snapshot", help="capture an opt-in live snapshot of processes, connections, and startup items")
    _add_common_options(snapshot)
    snapshot.add_argument("--limit", type=_positive_int, default=200, help="maximum items per section (default: 200)")
    snapshot.add_argument(
        "--allow-live",
        action="store_true",
        help="explicitly opt in to level 1 live inspection for this command",
    )

    checkpoint = commands.add_parser("checkpoint", help="create a trusted external evidence checkpoint")
    _add_common_options(checkpoint)
    checkpoint.add_argument("--out", required=True, help="checkpoint JSON output path")
    checkpoint.add_argument("--key", required=True, help="external HMAC key file")

    verify_checkpoint = commands.add_parser("verify-checkpoint", help="verify a checkpoint against the live database")
    _add_common_options(verify_checkpoint)
    verify_checkpoint.add_argument("--checkpoint", required=True, help="checkpoint JSON path")
    verify_checkpoint.add_argument("--key", required=True, help="external HMAC key file")

    offline_collect = commands.add_parser("collect-offline", help="verify and import supported evidence from an offline bundle")
    _add_common_options(offline_collect)
    offline_collect.add_argument("bundle_dir", help="Ichnos offline bundle directory")

    bundle = commands.add_parser("bundle", help="create or verify a checksummed offline evidence bundle")
    bundle_commands = bundle.add_subparsers(dest="bundle_action", required=True, parser_class=_ArgumentParser)
    bundle_create = bundle_commands.add_parser("create", help="copy evidence into a new offline bundle")
    bundle_create.add_argument("source_dir", help="directory containing copied evidence")
    bundle_create.add_argument("bundle_dir", help="new bundle output directory; must not already exist")
    bundle_create.add_argument("--source-host", required=True, help="host name from which evidence was copied")
    bundle_verify = bundle_commands.add_parser("verify", help="verify offline bundle checksums and inventory")
    bundle_verify.add_argument("bundle_dir", help="Ichnos offline bundle directory")
    return parser


def _settings_for_args(args: argparse.Namespace) -> Settings:
    settings = load_settings(getattr(args, "config", None))
    for warning in settings.warnings:
        print(f"warning: {_clean(warning)}", file=sys.stderr)
    db_override = getattr(args, "db", None)
    if db_override:
        path = Path(db_override).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        settings = replace(settings, db_path=path)
    return settings


def _prepare_database(settings: Settings) -> Path:
    db_path = Path(settings.db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return db_path


def _run_collect(settings: Settings) -> int:
    db_path = _prepare_database(settings)
    with SQLiteStore(str(db_path)) as store:
        preflight = store.verify_integrity()
        if not preflight.ok:
            print(f"error: evidence integrity failure: {preflight.summary}", file=sys.stderr)
            return 1
        results = ingest_all(store, settings)
        integrity = store.verify_integrity()
    source_failed = False
    for source, result in results.items():
        if isinstance(result, str):
            source_failed = True
            print(f"{_clean(source)}: error: {_clean(result)}")
            continue
        line = (
            f"{_clean(source)}: inserted={result.inserted} duplicates={result.duplicates} "
            f"unsupported={result.unsupported} malformed={result.malformed_count}"
        )
        if result.scanned or result.tagged or result.skipped_by_extension:
            line += (
                f" scanned={result.scanned} tagged={result.tagged}"
                f" skipped_by_extension={result.skipped_by_extension}"
            )
        if result.config_hash:
            line += f" config_hash={_clean(result.config_hash)}"
        if result.errors:
            source_failed = True
            line += f" errors={_clean('; '.join(result.errors))}"
        print(line)
    if not integrity.ok:
        print(f"error: evidence integrity failure: {integrity.summary}", file=sys.stderr)
        return 1
    succeeded = any(isinstance(result, IngestReport) and not result.errors for result in results.values())
    return 1 if source_failed or ((results or settings.enabled_sources) and not succeeded) else 0


def _run_report(settings: Settings, days: int) -> int:
    db_path = _prepare_database(settings)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    with SQLiteStore(str(db_path)) as store:
        integrity = store.verify_integrity()
        if not integrity.ok:
            print(f"error: evidence integrity failure: {integrity.summary}", file=sys.stderr)
            return 1
        reports = run_detection_playbooks(Query(store), start, end)
    if not reports:
        print("No Defender detections recorded in the selected window.")
        return 0
    for index, report in enumerate(reports):
        if index:
            print()
        print(render_report(report))
    return 0


def _render_timeline_lines(entries: Sequence[object]) -> list[str]:
    lines = ["", "Timeline"]
    if not entries:
        lines.append("(no events)")
        return lines
    for entry in entries:
        stamp = entry.timestamp.strftime("%H:%M:%S.%f")[:12]  # type: ignore[attr-defined]
        lines.append(
            f"{stamp} UTC  [{_clean(entry.source)}/{_clean(entry.kind)}]  "  # type: ignore[attr-defined]
            f"{_clean(entry.summary)}  ({_clean(entry.event_id)})"  # type: ignore[attr-defined]
        )
    return lines


def _run_investigate(settings: Settings, days: int, include_timeline: bool = False) -> int:
    db_path = _prepare_database(settings)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    with SQLiteStore(str(db_path)) as store:
        integrity = store.verify_integrity()
        if not integrity.ok:
            print(f"error: evidence integrity failure: {integrity.summary}", file=sys.stderr)
            return 1
        query = Query(store)
        detections = query.events_in_window(start, end, category="defender_detection")
        grouped: dict[str, list[Event]] = {}
        standalone: list[Event] = []
        for event in detections:
            detection_id = event.details.get("detection_id")
            if detection_id is None:
                standalone.append(event)
            else:
                grouped.setdefault(str(detection_id), []).append(event)
        groups = list(grouped.values()) + [[event] for event in standalone]
        groups.sort(key=lambda group: (min(item.timestamp for item in group), group[0].event_id))
        anchors = [
            Anchor(
                kind="detection",
                event=min(group, key=lambda item: (item.timestamp, item.event_id)),
                start=min(group, key=lambda item: (item.timestamp, item.event_id)).timestamp - timedelta(seconds=120),
                end=min(group, key=lambda item: (item.timestamp, item.event_id)).timestamp + timedelta(seconds=120),
            )
            for group in groups
        ]
        if not anchors:
            anchors = [Anchor(kind="window", event=None, start=start, end=end)]
        reports = [run_investigation(query, anchor) for anchor in anchors]
        timelines: list[list[object]] = []
        if include_timeline:
            for anchor in anchors:
                if anchor.kind == "detection" and anchor.event is not None:
                    timelines.append(list(run_detection_playbook(query, anchor.event).entries))
                else:
                    window_events = [
                        ev for ev in query.events_in_window(anchor.start, anchor.end)
                        if ev.category != "baseline"
                    ][:100]
                    timelines.append([_entry_from_event(ev) for ev in window_events])
    for index, report in enumerate(reports):
        if index:
            print()
        print(render_investigation(report))
        if include_timeline:
            for line in _render_timeline_lines(timelines[index]):
                print(line)
    return 0


def _run_protocol_list() -> int:
    document = {
        "protocols": [
            {
                "name": spec.name,
                "description": spec.description,
                "default_hours": spec.default_hours,
                "max_hours": spec.max_hours,
                "result_schema_version": spec.result_schema_version,
                "stages": [
                    {
                        "name": stage.name,
                        "description": stage.description,
                        "depends_on": list(stage.depends_on),
                    }
                    for stage in spec.stages
                ],
                "subprotocols": [
                    {
                        "name": item.name,
                        "description": item.description,
                        "selection": "internal deterministic evidence routing",
                    }
                    for item in spec.subprotocols
                ],
            }
            for spec in PROTOCOLS.values()
        ]
    }
    print(json.dumps(document, ensure_ascii=True, indent=2))
    return 0


def _main_finding_groups(findings: Sequence[Finding]) -> list[tuple[Finding, int, tuple[str, ...]]]:
    groups: dict[tuple[str, str, str, str, str], tuple[Finding, int, list[str]]] = {}
    for finding in findings:
        if not finding.evidence or finding.rule_id in {"download_source", "browser_history_downloads"}:
            continue
        if finding.rule_id == "system_changes" and finding.claim.startswith("Recorded services or scheduled tasks:"):
            continue
        key = (
            finding.rule_id,
            finding.claim,
            finding.strength,
            finding.coverage_status,
            finding.needed_followup,
        )
        group = groups.get(key)
        if group is None:
            group = (finding, 0, [])
            groups[key] = group
        group[2].extend(finding.evidence)
        groups[key] = (group[0], group[1] + 1, group[2])
    result = [
        (
            group[0],
            group[1],
            tuple(dict.fromkeys(group[2])),
        )
        for group in groups.values()
    ]
    result.sort(key=lambda item: _finding_sort_key(item[0]))
    return result[:2]


def _finding_sort_key(finding: Finding) -> tuple[int, int, int, str]:
    priority = {
        "av_detection": 0,
        "threat_setting_changed": 1,
        "log_cleared": 2,
        "persistence_writes": 3,
        "system_changes": 4,
        "recorder_gaps": 5,
        "process_activity": 6,
        "network_activity": 7,
        "download_source": 8,
        "browser_history_downloads": 9,
        "targeted_analysis_results": 10,
    }.get(finding.rule_id, 11)
    return (
        priority,
        0 if finding.strength == "strong" else 1,
        0 if finding.coverage_status == "covered" else 1,
        finding.claim.casefold(),
    )


def _coverage_source_name(source: object) -> str:
    return {
        "defender": "Defender",
        "sysmon": "Sysmon",
        "windows_security": "Security",
        "windows_eventlog": "Event logs",
        "windows_system": "System logs",
        "powershell_operational": "PowerShell",
        "zone_identifier": "Download tags",
        "windows_wfp": "Network",
        "windows_services": "Services",
        "scheduled_tasks": "Scheduled tasks",
        "targeted_analysis": "File analysis",
        "chromium_history": "Browser history",
    }.get(str(source), _clean(str(source)))


def _coverage_summary_line(
    source_coverage: Sequence[dict[str, object]],
    findings: Sequence[Finding],
    partial: bool,
) -> str:
    source_items = {str(item.get("source")): item for item in source_coverage}
    source_status = {
        source: str(item.get("status", "unknown"))
        for source, item in source_items.items()
    }
    relevant_sources = dict.fromkeys(
        source
        for finding in findings
        for source in finding.required_sources
    )
    gaps = []
    for source in relevant_sources:
        status = source_status.get(source, "unknown")
        if status != "covered":
            label = "partial" if status == "partial" else "unavailable"
            gaps.append(f"{_coverage_source_name(source)} {label}")
    if gaps:
        labels = gaps[:3]
        if len(gaps) > len(labels):
            labels.append("other relevant sources incomplete")
        line = "Coverage: " + "; ".join(labels)
        causes = [
            f"{_coverage_source_name(source)}: {reason}"
            for source in relevant_sources
            if source_status.get(source) != "covered"
            and (reason := _coverage_reason(source_items.get(source))) is not None
        ]
        if causes:
            line += " | Cause: " + "; ".join(causes[:2])
        return line
    if findings:
        return "Coverage: main finding sources covered"
    if partial:
        incomplete = [
            item for item in source_coverage
            if item.get("enabled") is True and item.get("status") != "covered"
        ]
        causes = [
            f"{_coverage_source_name(item.get('source'))}: {reason}"
            for item in incomplete[:2]
            if (reason := _coverage_reason(item)) is not None
        ]
        return "Coverage: incomplete" + (" | " + "; ".join(causes) if causes else "")
    return "Coverage: complete"


def _coverage_reason(item: dict[str, object] | None) -> str | None:
    if item is None:
        return None
    reasons = item.get("reasons")
    if not isinstance(reasons, (list, tuple)):
        return None
    useful = [
        str(reason)
        for reason in reasons
        if isinstance(reason, str)
        and not reason.startswith("Successful ")
        and not reason.startswith("No successful collection run")
        and not reason.startswith("Stored ")
    ]
    cause = next(
        (
            value for value in useful
            if value.startswith("Collection error:")
            or "event limit" in value
            or "audit-policy" in value
            or "policy is disabled or unknown" in value
            or "unsupported record" in value
            or "malformed record" in value
        ),
        None,
    )
    reason = cause or (useful[0] if useful else next(
        (str(value) for value in reasons if isinstance(value, str)),
        None,
    ))
    if reason is None:
        return None
    cleaned = _clean(reason)
    return cleaned if len(cleaned) <= 220 else cleaned[:217].rstrip() + "..."


def _result_state(result: ProtocolResult, has_findings: bool) -> str:
    if has_findings:
        return "Confirmed in this window (recorded evidence; malicious activity is not established)"
    if not result.integrity_ok or result.partial:
        return "Possible but undercovered"
    return "No implemented check found anything"


def _render_protocol_summary(result: ProtocolResult) -> str:
    findings = result.findings
    groups = _main_finding_groups(findings)
    classification = {
        "findings_require_review": "Findings require review",
        "insufficient_or_unknown_coverage": "Insufficient or unknown coverage",
        "no_notable_findings": "No notable findings in available records",
    }.get(result.classification, _clean(str(result.classification)))
    integrity = "verified" if result.integrity_ok else "not verified"
    has_recorded_findings = any(finding.evidence for finding in findings)
    lines = [
        "Ichnos run summary",
        f"Result: {_result_state(result, has_recorded_findings)}",
        f"Classification: {classification}",
        (
            f"Integrity: {integrity} | Window (UTC): "
            f"{result.window_start:%Y-%m-%d %H:%M} to {result.window_end:%Y-%m-%d %H:%M}"
        ),
        "",
        "Main findings:",
    ]
    if groups:
        for finding, _, evidence in groups:
            claim = _clean(finding.claim)
            if finding.rule_id == "av_detection" and "eicar" in claim.casefold() and "quarantin" in claim.casefold():
                claim = "Defender recorded the EICAR detection and quarantine."
            source = _coverage_source_name(finding.required_sources[0]) if finding.required_sources else "Source not recorded"
            lines.append(f"- {claim} ({finding.strength} evidence; {source}, {len(evidence)} records).")
    else:
        lines.append("- No primary findings recorded.")
    lines.extend(("", _coverage_summary_line(result.source_coverage, [group[0] for group in groups], result.partial)))
    critical = next(
        (finding for finding, _, _ in groups if finding.rule_id == "av_detection"),
        None,
    )
    if critical is not None:
        next_action = critical.needed_followup
    elif groups:
        next_action = groups[0][0].needed_followup
    elif not result.integrity_ok:
        next_action = "Verify stored evidence integrity before reviewing records."
    elif result.partial:
        next_action = "Restore relevant source coverage before drawing conclusions."
    else:
        next_action = "Continue collecting evidence."
    lines.append("")
    lines.append("Next: " + _clean(next_action))
    return "\n".join(lines)


def _run_protocol(settings: Settings, hours: int, json_output: bool = False) -> int:
    db_path = _prepare_database(settings)
    with SQLiteStore(str(db_path)) as store:
        with store.collection_lock():
            result = run_regular_protocol(
                store,
                settings,
                hours=hours,
                state_path=settings.data_dir / "protocol-state.json",
                database_identity=db_path.resolve(),
            )
    if json_output:
        print(json.dumps(result.to_dict(), ensure_ascii=True, indent=2))
    else:
        print(_render_protocol_summary(result))
    collect_stage = next(
        (stage for stage in result.stages if stage.name == "collect"),
        None,
    )
    return 0 if result.integrity_ok and collect_stage is not None and collect_stage.status != "failed" else 1


def _run_ask(settings: Settings, question: str, days: int, allow_ai: bool) -> int:
    if not allow_ai:
        print("AI is opt-in; rerun with --allow-ai. No evidence was read or sent.", file=sys.stderr)
        return 2
    db_path = _prepare_database(settings)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    with SQLiteStore(str(db_path)) as store:
        query = Query(store)
        events = store.events_in_window(start, end)
        investigation = run_investigation(
            query,
            Anchor(kind="window", event=None, start=start, end=end),
        )
        context = build_ai_context(
            events,
            investigation.findings,
            build_evidence_facts(events),
            coverage_for_window(query, start, end),
        )
        try:
            answer = ask_ai(question, context, UnavailableProvider(), store)
        except ProviderUnavailable as exc:
            print(f"AI provider unavailable/unconfigured: {exc}", file=sys.stderr)
            return 2
        if not answer.verified:
            print(answer.answer)
            return 1
        print(answer.answer)
    return 0


def _run_status(settings: Settings, coverage_days: int = 7) -> int:
    db_path = _prepare_database(settings)
    coverage_end = datetime.now(timezone.utc)
    coverage_start = coverage_end - timedelta(days=coverage_days)
    with SQLiteStore(str(db_path)) as store:
        query = Query(store)
        integrity = query.verify_integrity()
        if integrity.ok:
            coverage = coverage_for_window(
                query,
                coverage_start,
                coverage_end,
            )
            coverage_sources = coverage.sources
        else:
            coverage_sources = ()
        categories = query.category_counts()
        oldest_dt, newest_dt = query.event_time_bounds()

    print(f"Database: {_clean(str(db_path))}")
    integrity_label = "verified" if integrity.ok else "EVIDENCE INTEGRITY UNKNOWN"
    print(f"Integrity: {integrity_label} ({_clean(integrity.summary)})")
    print("Events by category:")
    if categories:
        for category, count in categories:
            print(f"  {_clean(category)}: {count}")
    else:
        print("  (none)")
    print(f"Oldest event: {_clean(_format_cli_time(oldest_dt)) if oldest_dt else '(none)'}")
    print(f"Newest event: {_clean(_format_cli_time(newest_dt)) if newest_dt else '(none)'}")
    sources = ", ".join(_clean(source) for source in settings.enabled_sources)
    print(f"Enabled sources: {sources or '(none)'}")
    print(f"Coverage window: {_clean(_format_cli_time(coverage_start))} to {_clean(_format_cli_time(coverage_end))}")
    for source in coverage_sources:
        oldest = _format_cli_time(source.oldest_stored) if source.oldest_stored else "(none)"
        newest = _format_cli_time(source.newest_stored) if source.newest_stored else "(none)"
        line = (
            f"Coverage {source.source}: {source.status}; successful_runs={source.successful_runs}; "
            f"failed_runs={source.failed_runs}; oldest={oldest}; newest={newest}"
        )
        if source.last_successful_run:
            line += f"; last_successful_run={_format_cli_time(source.last_successful_run)}"
        if source.config_hash:
            line += f"; config_hash={source.config_hash}"
        print(_clean(line))
        for reason in source.reasons:
            print(f"  note: {_clean(reason)}")
    return 0


def _run_tools(settings: Settings) -> int:
    for spec in TOOLS.values():
        implementation = "implemented" if spec.implemented else "planned"
        access = "allowed" if settings.granted_level >= spec.level else f"needs level {spec.level}"
        mode = "read-only" if spec.read_only else "system-changing"
        print(
            f"{_clean(spec.name)} | level {spec.level} | {implementation} | {mode} | {access} | "
            f"{_clean(spec.description)} | Privacy: {_clean(spec.privacy_note)}"
        )
    return 0


def _run_audit(settings: Settings, limit: int) -> int:
    db_path = _prepare_database(settings)
    with SQLiteStore(str(db_path)) as store:
        integrity = store.verify_integrity()
        if not integrity.ok:
            print(f"error: evidence integrity failure: {integrity.summary}", file=sys.stderr)
            return 1
        entries = store.audit_list(limit)
    if not entries:
        print("No tool calls have been recorded.")
        return 0
    for entry in entries:
        error = f"; error={_clean(str(entry['error']))}" if entry["error"] else ""
        print(
            f"{_clean(str(entry['time']))} caller={_clean(str(entry['caller']))} "
            f"tool={_clean(str(entry['tool']))} level={entry['level']} "
            f"ok={str(entry['ok']).lower()} count={entry['result_count']} "
            f"params={_clean(str(entry['params_json']))}{error}"
        )
    return 0


def _format_endpoint(address: object, port: object) -> str:
    addr_text = _clean(str(address)) if address else "*"
    if port is None:
        return addr_text
    return f"{addr_text}:{port}"


def _print_snapshot_processes(proc_data: dict[str, object], truncated: bool) -> None:
    processes = proc_data.get("items", [])
    if not isinstance(processes, list):
        return
    header = f"Processes ({len(processes)} of {proc_data.get('total_observed', len(processes))})"
    if truncated:
        header += " [truncated]"
    print(header)
    unavailable = proc_data.get("unavailable_fields", [])
    if unavailable:
        print(f"  unavailable fields: {_clean(', '.join(str(x) for x in unavailable))}")
    for item in processes:
        if not isinstance(item, dict):
            continue
        print(
            f"  pid={item.get('pid')} ppid={item.get('ppid')} "
            f"name={_clean(str(item.get('name') or '(unknown)'))} "
            f"exe={_clean(str(item.get('exe') or '(unavailable)'))}"
        )


def _print_snapshot_network(conn_result_ok: bool, conn_error: str | None, conn_data: dict[str, object], truncated: bool) -> None:
    if not conn_result_ok:
        print(f"Network snapshot failed: {_clean(conn_error or 'error')}")
        return
    connections = conn_data.get("connections", [])
    listeners = conn_data.get("listeners", [])
    suffix = " [truncated]" if truncated else ""
    if conn_data.get("unavailable_reason"):
        print(f"Network unavailable: {_clean(str(conn_data['unavailable_reason']))}")
    unavailable = conn_data.get("unavailable_fields", [])
    if unavailable:
        print(f"  network unavailable fields: {_clean(', '.join(str(x) for x in unavailable))}")

    conn_count = len(connections) if isinstance(connections, list) else 0
    print(f"Connections ({conn_count} of {conn_data.get('total_connections', 0)}){suffix}")
    if isinstance(connections, list):
        for item in connections:
            if not isinstance(item, dict):
                continue
            local_ep = _format_endpoint(item.get("local_address"), item.get("local_port"))
            remote_ep = _format_endpoint(item.get("remote_address"), item.get("remote_port"))
            print(
                f"  {_clean(str(item.get('protocol') or ''))} {local_ep} -> {remote_ep} "
                f"status={_clean(str(item.get('status') or ''))} "
                f"pid={item.get('pid')} proc={_clean(str(item.get('process_name') or '(unavailable)'))}"
            )

    list_count = len(listeners) if isinstance(listeners, list) else 0
    print(f"Listeners ({list_count} of {conn_data.get('total_listeners', 0)}){suffix}")
    if isinstance(listeners, list):
        for item in listeners:
            if not isinstance(item, dict):
                continue
            local_ep = _format_endpoint(item.get("local_address"), item.get("local_port"))
            print(
                f"  {_clean(str(item.get('protocol') or ''))} {local_ep} "
                f"status={_clean(str(item.get('status') or ''))} "
                f"pid={item.get('pid')} proc={_clean(str(item.get('process_name') or '(unavailable)'))}"
            )


def _print_snapshot_startup(startup_ok: bool, startup_error: str | None, startup_data: dict[str, object], truncated: bool) -> None:
    if not startup_ok:
        print(f"Startup items failed: {_clean(startup_error or 'error')}")
        return
    startup_items = startup_data.get("items", [])
    if not isinstance(startup_items, list):
        return
    header = f"Startup items ({len(startup_items)} of {startup_data.get('total_observed', len(startup_items))})"
    if truncated:
        header += " [truncated]"
    print(header)
    unavail_sources = startup_data.get("unavailable_sources", [])
    if unavail_sources:
        formatted = ", ".join(
            f"{item.get('source')} ({item.get('reason')})"
            for item in unavail_sources
            if isinstance(item, dict)
        )
        print(f"  unavailable sources: {_clean(formatted)}")
    for item in startup_items:
        if not isinstance(item, dict):
            continue
        print(
            f"  [{_clean(str(item.get('scope') or ''))}] {_clean(str(item.get('location') or ''))} | "
            f"{_clean(str(item.get('name') or ''))} -> {_clean(str(item.get('value') or '(unavailable)'))}"
        )


def _run_snapshot(settings: Settings, limit: int, allow_live: bool) -> int:
    db_path = _prepare_database(settings)
    effective = replace(settings, granted_level=max(settings.granted_level, 1)) if allow_live else settings
    with SQLiteStore(str(db_path)) as store:
        proc_result = call_tool(store, effective, "live_processes", {"limit": limit}, caller="cli")
        if not proc_result.ok:
            if proc_result.error == "needs permission level 1":
                print(
                    "error: live snapshot needs permission level 1 "
                    "(set granted_level = 1 in config.toml or pass --allow-live)",
                    file=sys.stderr,
                )
            else:
                print(f"error: {_clean(proc_result.error or 'live snapshot failed')}", file=sys.stderr)
            return 1
        conn_result = call_tool(store, effective, "live_connections", {"limit": limit}, caller="cli")
        startup_result = call_tool(store, effective, "startup_items", {"limit": limit}, caller="cli")

    proc_data = proc_result.data if isinstance(proc_result.data, dict) else {}
    conn_data = conn_result.data if isinstance(conn_result.data, dict) else {}
    startup_data = startup_result.data if isinstance(startup_result.data, dict) else {}

    snapshot_time = _clean(str(proc_data.get("snapshot_time_utc") or ""))
    print(f"Live snapshot at {snapshot_time}")
    if proc_data.get("note"):
        print(f"Note: {_clean(str(proc_data['note']))}")

    _print_snapshot_processes(proc_data, proc_result.truncated)
    _print_snapshot_network(conn_result.ok, conn_result.error, conn_data, conn_result.truncated)
    _print_snapshot_startup(startup_result.ok, startup_result.error, startup_data, startup_result.truncated)
    return 0


def _format_cli_time(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _run_checkpoint(settings: Settings, out: str, key_path: str) -> int:
    db_path = _prepare_database(settings)
    key = read_key_file(key_path)
    with SQLiteStore(str(db_path)) as store:
        store.create_trusted_export(out, key)
    print(f"Trusted checkpoint: {_clean(str(out))}")
    return 0


def _run_verify_checkpoint(settings: Settings, checkpoint_path: str, key_path: str) -> int:
    db_path = _prepare_database(settings)
    key = read_key_file(key_path)
    with SQLiteStore(str(db_path)) as store:
        verified, reason = store.verify_trusted_export(checkpoint_path, key)
    if not verified:
        print(f"error: {_clean(reason)}", file=sys.stderr)
        return 1
    print(reason)
    return 0


def _run_bundle_create(source_dir: str, bundle_dir: str, source_host: str) -> int:
    manifest = create_bundle(
        source_dir,
        bundle_dir,
        source_host=source_host,
        parser_versions=supported_parser_versions(),
    )
    print(
        f"Offline bundle created: id={_clean(str(manifest['bundle_id']))} "
        f"files={len(manifest['files'])} path={_clean(str(bundle_dir))}"
    )
    return 0


def _run_bundle_verify(bundle_dir: str) -> int:
    verified = require_verified_bundle(bundle_dir)
    manifest = verified.manifest or {}
    print(
        f"Offline bundle verified: id={_clean(str(manifest.get('bundle_id') or 'unknown'))} "
        f"files={len(manifest.get('files', []))}"
    )
    return 0


def _run_collect_offline(settings: Settings, bundle_dir: str) -> int:
    parsed = parse_offline_bundle(bundle_dir)
    now = datetime.now(timezone.utc)
    db_path = _prepare_database(settings)
    with SQLiteStore(str(db_path)) as store:
        inserted, duplicates = store.add_new(parsed.events)
        store.record_collection_run(
            source="chromium_history",
            collected_at=now,
            started_at=now,
            completed_at=datetime.now(timezone.utc),
            oldest_available=None,
            newest_available=None,
            recording_start=None,
            recording_end=None,
            config_hash=None,
            inserted=inserted,
            duplicates=duplicates,
            status="success",
            source_metadata={
                "bundle_id": parsed.bundle_id,
                "source_host": parsed.source_host,
                "artifacts_parsed": parsed.artifacts_parsed,
                "parser_version": supported_parser_versions()["chromium_history"],
                "skipped_rows": parsed.skipped_rows,
                "truncated": parsed.truncated,
                "coverage_note": "Imported history is point-in-time artifact evidence, not proof of continuous browser recording.",
            },
        )
    print(
        f"Offline import: host={_clean(parsed.source_host)} artifacts={parsed.artifacts_parsed} "
        f"events={inserted} duplicates={duplicates} skipped={parsed.skipped_rows}"
        f"{' truncated' if parsed.truncated else ''}"
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
        settings = _settings_for_args(args)
        if args.command == "collect":
            return _run_collect(settings)
        if args.command == "report":
            return _run_report(settings, args.days)
        if args.command == "investigate":
            return _run_investigate(settings, args.days, args.timeline)
        if args.command == "run":
            return _run_protocol(settings, args.hours, args.json)
        if args.command == "protocol":
            if args.protocol_action == "list":
                return _run_protocol_list()
        if args.command == "ask":
            return _run_ask(settings, args.question, args.days, args.allow_ai)
        if args.command == "status":
            return _run_status(settings, getattr(args, "coverage_days", 7))
        if args.command == "tools":
            return _run_tools(settings)
        if args.command == "audit":
            return _run_audit(settings, args.limit)
        if args.command == "snapshot":
            return _run_snapshot(settings, args.limit, args.allow_live)
        if args.command == "checkpoint":
            return _run_checkpoint(settings, args.out, args.key)
        if args.command == "verify-checkpoint":
            return _run_verify_checkpoint(settings, args.checkpoint, args.key)
        if args.command == "bundle":
            if args.bundle_action == "create":
                return _run_bundle_create(args.source_dir, args.bundle_dir, args.source_host)
            if args.bundle_action == "verify":
                return _run_bundle_verify(args.bundle_dir)
        if args.command == "collect-offline":
            return _run_collect_offline(settings, args.bundle_dir)
        raise ValueError(f"unsupported command: {args.command}")
    except Exception as exc:
        message = str(exc).strip() or type(exc).__name__
        print(f"error: {_clean(message)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
