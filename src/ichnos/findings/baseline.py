from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from ichnos.sanitize import normalize_image
from ichnos.schema.event import Event


@dataclass(frozen=True)
class BaselineEntry:
    name: str
    match_category: str
    match_image_suffix: str | None
    match_target_contains: str | None
    reason: str
    source: str
    added: str
    benign_alternatives: tuple[str, ...] = ()
    match_source: str | None = None
    match_source_event_id: int | None = None
    minimum_burst_count: int = 0
    burst_window_seconds: float = 1.0


BASELINE = (
    BaselineEntry(
        name="Edge autostart reset",
        match_category="registry_set/registry_change",
        match_image_suffix="msedge.exe",
        match_target_contains=r"\currentversion\run\microsoftedgeautolaunch",
        reason="the browser resets its own autostart Run value in the lab",
        source="Sysmon lab observation (docs/plan.md)",
        added="2026-11-04",
        benign_alternatives=(
            "A browser update or user-selected startup preference can rewrite this value.",
        ),
        match_source="sysmon",
    ),
    BaselineEntry(
        name="VMware Tools console child",
        match_category="process_create",
        match_image_suffix="vmtoolsd.exe",
        match_target_contains=None,
        reason="VMware Tools spawns console tools in the lab",
        source="Sysmon lab observation (docs/plan.md)",
        added="2026-11-04",
        benign_alternatives=(
            "VMware guest integration and user-opened console tools can produce this process lineage.",
        ),
        match_source="sysmon",
    ),
    BaselineEntry(
        name="Defender configuration-change burst context",
        match_category="defender_config_change",
        match_image_suffix=None,
        match_target_contains=None,
        reason="a local lab observed about 45 Defender setting-change records in one second; context only, not a benign verdict",
        source="Local lab observation documented in docs/plan.md",
        added="2026-12-27",
        benign_alternatives=(
            "A user-initiated setting change or product/policy refresh may produce a burst.",
        ),
        match_source="defender",
        match_source_event_id=5007,
        minimum_burst_count=45,
        burst_window_seconds=1.0,
    ),
)


def is_routine(event: Event) -> BaselineEntry | None:
    image_names = {
        _file_name(normalized).casefold()
        for value in (event.image, event.parent_image)
        if (normalized := normalize_image(value)) is not None
    }
    target = (event.details.get("target_object") or "").casefold()
    for entry in BASELINE:
        if entry.minimum_burst_count:
            continue
        if entry.match_source and event.source != entry.match_source:
            continue
        if entry.match_source_event_id is not None and event.source_event_id != entry.match_source_event_id:
            continue
        if event.category not in entry.match_category.split("/"):
            continue
        if entry.match_image_suffix and entry.match_image_suffix.casefold() not in image_names:
            continue
        if entry.match_target_contains and entry.match_target_contains.casefold() not in target:
            continue
        return entry
    return None


def burst_context(events: list[Event] | tuple[Event, ...]) -> tuple[BaselineEntry, tuple[str, ...]] | None:
    """Return provenance for a documented high-rate pattern without suppressing it."""
    ordered = sorted(events, key=lambda event: (event.timestamp, event.event_id))
    for entry in BASELINE:
        if not entry.minimum_burst_count:
            continue
        matching = [
            event
            for event in ordered
            if event.category in entry.match_category.split("/")
            and (entry.match_source is None or event.source == entry.match_source)
            and (
                entry.match_source_event_id is None
                or event.source_event_id == entry.match_source_event_id
            )
        ]
        by_host: dict[str, list[Event]] = {}
        for event in matching:
            by_host.setdefault(event.host, []).append(event)
        window = timedelta(seconds=entry.burst_window_seconds)
        for same_host in by_host.values():
            left = 0
            for right, event in enumerate(same_host):
                while event.timestamp - same_host[left].timestamp > window:
                    left += 1
                if right - left + 1 >= entry.minimum_burst_count:
                    group = same_host[left : right + 1]
                    return entry, tuple(item.event_id for item in group)
    return None


def _file_name(value: str) -> str:
    return value.replace("/", "\\").rsplit("\\", 1)[-1]
