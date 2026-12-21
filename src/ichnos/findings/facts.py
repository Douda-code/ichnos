from __future__ import annotations

from ichnos.findings.models import Anchor
from ichnos.query.api import Query
from ichnos.schema.event import Event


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
