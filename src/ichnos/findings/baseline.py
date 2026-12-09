from __future__ import annotations

from dataclasses import dataclass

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


BASELINE = (
    BaselineEntry(
        name="Edge autostart reset",
        match_category="registry_set/registry_change",
        match_image_suffix="msedge.exe",
        match_target_contains=r"\currentversion\run\microsoftedgeautolaunch",
        reason="the browser resets its own autostart Run value in the lab",
        source="Sysmon lab observation (docs/plan.md)",
        added="2026-11-04",
    ),
    BaselineEntry(
        name="VMware Tools console child",
        match_category="process_create",
        match_image_suffix="vmtoolsd.exe",
        match_target_contains=None,
        reason="VMware Tools spawns console tools in the lab",
        source="Sysmon lab observation (docs/plan.md)",
        added="2026-11-04",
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
        if event.category not in entry.match_category.split("/"):
            continue
        if entry.match_image_suffix and entry.match_image_suffix.casefold() not in image_names:
            continue
        if entry.match_target_contains and entry.match_target_contains.casefold() not in target:
            continue
        return entry
    return None


def _file_name(value: str) -> str:
    return value.replace("/", "\\").rsplit("\\", 1)[-1]
