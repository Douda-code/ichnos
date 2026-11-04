from __future__ import annotations

from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.findings.models import Anchor


def related_processes(query: Query, anchor: Anchor) -> list[Event]:
    """Return the anchor process, up to three generations each way, without repeats."""
    process: Event | None = None
    if anchor.kind == "detection" and anchor.event is not None:
        process = query.detection_chain(anchor.event).process
    if process is None or process.process_guid is None:
        return []

    found: dict[str, Event] = {process.event_id: process}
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
