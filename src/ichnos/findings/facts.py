from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import timedelta
from typing import Literal

from ichnos.findings.models import Anchor
from ichnos.query.api import Query
from ichnos.sanitize import normalize_image
from ichnos.schema.event import Event


EntityType = Literal["file", "process", "endpoint", "account", "persistence"]
Uncertainty = Literal["none", "ambiguous", "unknown"]


@dataclass(frozen=True)
class EvidenceEntity:
    kind: EntityType
    key: str


@dataclass(frozen=True)
class EvidenceFact:
    subject: EvidenceEntity
    relation: str
    object: EvidenceEntity | None
    evidence_event_ids: tuple[str, ...]
    uncertainty: Uncertainty
    uncertainty_note: str | None = None


@dataclass(frozen=True)
class EventBurst:
    fingerprint: str
    event_ids: tuple[str, ...]
    first_seen: Event
    last_seen: Event
    identity_uncertainty: Uncertainty

    @property
    def count(self) -> int:
        return len(self.event_ids)


@dataclass
class _BurstBuilder:
    fingerprint: str
    event_ids: list[str]
    first_seen: Event
    last_seen: Event
    identity_uncertainty: Uncertainty


def build_evidence_facts(events: list[Event] | tuple[Event, ...]) -> tuple[EvidenceFact, ...]:
    """Create typed, host-scoped relations without resolving missing identities."""
    facts: dict[tuple[EvidenceEntity, str, EvidenceEntity | None, Uncertainty, str | None], list[str]] = {}
    for event in sorted(events, key=lambda item: (item.timestamp, item.event_id)):
        process = _process_entity(event)
        process_uncertainty: Uncertainty = "none" if event.process_guid else (
            "ambiguous" if event.pid is not None or normalize_image(event.image) else "unknown"
        )
        process_note = None if event.process_guid else (
            "No process GUID is present; PID and image are contextual pivots, not instance identity."
            if process_uncertainty == "ambiguous"
            else "No process identity fields are present."
        )

        image = normalize_image(event.image)
        if image:
            _add_fact(
                facts, process, "image_file", _path_entity(event.host, image),
                event.event_id, process_uncertainty, process_note,
            )
        if event.file_hash:
            _add_fact(
                facts, process, "observed_file_hash",
                EvidenceEntity(
                    "file",
                    f"{event.source.casefold()}|hash:{event.file_hash.casefold()}",
                ),
                event.event_id, "ambiguous",
                "The event links this hash value to its process context; the normalized field does not record an algorithm label.",
            )

        for raw_path in _file_paths(event):
            _add_fact(
                facts, process, "referenced_file", _path_entity(event.host, raw_path),
                event.event_id, process_uncertainty, process_note,
            )

        endpoint = _endpoint_entity(event)
        if endpoint is not None:
            _add_fact(
                facts, process, "network_activity", endpoint, event.event_id,
                process_uncertainty, process_note,
            )

        if event.user:
            domain = next(
                (
                    value.strip()
                    for key in ("targetdomainname", "subjectdomainname", "domain")
                    if isinstance((value := event.details.get(key)), str)
                    and value.strip()
                    and value.strip() != "-"
                ),
                None,
            )
            account_identity = (
                f"domain:{domain.casefold()}|user:{event.user.casefold()}"
                if domain
                else f"source:{event.source.casefold()}|user:{event.user.casefold()}"
            )
            account = EvidenceEntity(
                "account",
                f"{event.host.casefold()}|{account_identity}",
            )
            _add_fact(
                facts, account, "named_in_event", None, event.event_id, "ambiguous",
                "The normalized user field can identify an actor or target depending on the source and event category.",
            )

        persistence = _persistence_entity(event)
        if persistence is not None:
            _add_fact(
                facts, process, "changed_persistence", persistence, event.event_id,
                process_uncertainty, process_note,
            )

    return tuple(
        EvidenceFact(
            subject=key[0],
            relation=str(key[1]),
            object=key[2],
            evidence_event_ids=tuple(sorted(event_ids)),
            uncertainty=key[3],
            uncertainty_note=key[4],
        )
        for key, event_ids in sorted(
            facts.items(),
            key=lambda item: (
                item[0][0].kind, item[0][0].key, item[0][1],
                item[0][2].kind if item[0][2] else "",
                item[0][2].key if item[0][2] else "",
                item[0][3], item[0][4] or "",
            ),
        )
    )


def group_event_bursts(
    events: list[Event] | tuple[Event, ...],
    *,
    window_seconds: float = 1.0,
) -> tuple[EventBurst, ...]:
    """Group exact semantic duplicates/bursts while retaining every event ID."""
    if window_seconds < 0:
        raise ValueError("window_seconds must be non-negative")
    window = timedelta(seconds=window_seconds)
    ordered = sorted(events, key=lambda item: (item.timestamp, item.event_id))
    groups: list[_BurstBuilder] = []
    current_by_fingerprint: dict[str, _BurstBuilder] = {}
    for event in ordered:
        fingerprint = _event_fingerprint(event)
        group = current_by_fingerprint.get(fingerprint)
        if group is not None and event.timestamp - group.last_seen.timestamp <= window:
            group.event_ids.append(event.event_id)
            group.last_seen = event
            continue
        uncertainty: Uncertainty = (
            "none" if event.process_guid
            else "ambiguous" if event.pid is not None or normalize_image(event.image)
            else "unknown"
        )
        group = _BurstBuilder(
            fingerprint=fingerprint,
            event_ids=[event.event_id],
            first_seen=event,
            last_seen=event,
            identity_uncertainty=uncertainty,
        )
        groups.append(group)
        current_by_fingerprint[fingerprint] = group

    return tuple(
        EventBurst(
            fingerprint=group.fingerprint,
            event_ids=tuple(group.event_ids),
            first_seen=group.first_seen,
            last_seen=group.last_seen,
            identity_uncertainty=group.identity_uncertainty,
        )
        for group in sorted(
            groups,
            key=lambda item: (item.first_seen.timestamp, item.fingerprint),
        )
    )


def _add_fact(
    facts: dict[tuple[EvidenceEntity, str, EvidenceEntity | None, Uncertainty, str | None], list[str]],
    subject: EvidenceEntity,
    relation: str,
    obj: EvidenceEntity | None,
    event_id: str,
    uncertainty: Uncertainty,
    note: str | None,
) -> None:
    key = (subject, relation, obj, uncertainty, note)
    event_ids = facts.setdefault(key, [])
    if event_id not in event_ids:
        event_ids.append(event_id)


def _process_entity(event: Event) -> EvidenceEntity:
    if event.process_guid:
        return EvidenceEntity(
            "process",
            f"{event.host.casefold()}|{event.source.casefold()}|guid:{event.process_guid.casefold()}",
        )
    return EvidenceEntity("process", f"{event.host.casefold()}|event:{event.event_id}")


def _file_paths(event: Event) -> tuple[str, ...]:
    values = (
        event.details.get("target_file"),
        event.details.get("TargetFilename"),
        event.details.get("file_path"),
        event.details.get("file_name"),
        event.details.get("path"),
    )
    return tuple(value for value in values if isinstance(value, str) and value.strip())


def _path_entity(host: str, path: str) -> EvidenceEntity:
    normalized = path.strip().replace("/", "\\").casefold()
    return EvidenceEntity("file", f"{host.casefold()}|path:{normalized}")


def _endpoint_entity(event: Event) -> EvidenceEntity | None:
    address_keys = (
        ("source_address",)
        if event.category == "wfp_listen"
        else ("DestinationIp", "dest_address", "QueryName", "DestinationHostname")
    )
    address = next(
        (
            value.strip()
            for key in address_keys
            if isinstance((value := event.details.get(key)), str) and value.strip()
        ),
        None,
    )
    if address is None:
        return None
    port_keys = (
        ("source_port",)
        if event.category == "wfp_listen"
        else ("DestinationPort", "dest_port")
    )
    port = next(
        (
            str(value).strip()
            for key in port_keys
            if (value := event.details.get(key)) is not None
        ),
        "",
    )
    protocol = event.details.get("Protocol") or event.details.get("protocol") or ""
    return EvidenceEntity(
        "endpoint",
        f"{address.casefold()}|port:{port}|protocol:{str(protocol).casefold()}",
    )


def _persistence_entity(event: Event) -> EvidenceEntity | None:
    if event.category not in {
        "registry_set", "registry_change", "service_entry", "security_service_install",
        "system_service_install", "scheduled_task", "security_task_create",
    }:
        return None
    target = next(
        (
            str(event.details[key]).strip()
            for key in (
                "target_object", "service_name", "servicename", "task_name", "taskname",
            )
            if event.details.get(key)
        ),
        None,
    )
    key = f"{event.host.casefold()}|{event.category.casefold()}|{target.casefold()}" if target else (
        f"{event.host.casefold()}|event:{event.event_id}"
    )
    return EvidenceEntity("persistence", key)


def _event_fingerprint(event: Event) -> str:
    payload = {
        "source": event.source,
        "source_event_id": event.source_event_id,
        "host": event.host,
        "category": event.category,
        "process_guid": event.process_guid,
        "pid": event.pid,
        "image": normalize_image(event.image),
        "command_line": event.command_line,
        "user": event.user,
        "parent_guid": event.parent_guid,
        "parent_image": normalize_image(event.parent_image),
        "file_hash": event.file_hash,
        "details": event.details,
    }
    encoded = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def related_processes(query: Query, anchor: Anchor) -> list[Event]:
    """Return anchor-related process_create events (up to 3 generations when rooted)."""
    seeds: list[Event] = []
    if anchor.kind == "detection" and anchor.event is not None:
        proc = query.detection_chain(anchor.event).process
        if proc is not None:
            seeds.append(proc)
    elif anchor.kind == "process":
        if anchor.event is not None and anchor.event.category == "process_create":
            seeds.append(anchor.event)
        elif anchor.target:
            seeds.extend(
                event for event in query.events_for_process(anchor.target)
                if event.category == "process_create"
            )
    elif anchor.kind == "file" and anchor.target:
        for event in query.events_for_file(path=anchor.target, start=anchor.start, end=anchor.end):
            if event.category == "process_create":
                seeds.append(event)
            elif event.process_guid:
                seeds.extend(
                    item for item in query.events_for_process(event.process_guid)
                    if item.category == "process_create"
                )
    else:
        return [
            event for event in query.events_in_window(anchor.start, anchor.end, category="process_create")[:50]
        ]

    if not seeds:
        return []

    found: dict[str, Event] = {}
    for process in seeds:
        found[process.event_id] = process
        if process.process_guid is None:
            continue
        tree = query.process_tree(process.process_guid, max_depth=3)
        if tree is not None:
            stack = [tree]
            while stack:
                node = stack.pop()
                found[node.event.event_id] = node.event
                stack.extend(reversed(node.children))
        for parent in query.ancestors(process.process_guid, max_depth=3):
            found[parent.event_id] = parent
    return [event for event in found.values() if event.category == "process_create"]
