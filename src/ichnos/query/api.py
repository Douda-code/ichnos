from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore


@dataclass(frozen=True)
class ProcessNode:
    event: Event
    children: tuple[ProcessNode, ...]


class Query:
    def __init__(self, store: SQLiteStore) -> None:
        self._store = store

    def events_in_window(
        self,
        start: datetime,
        end: datetime,
        category: str | None = None,
    ) -> list[Event]:
        return self._store.events_in_window(start, end, category)

    def events_for_process(self, process_guid: str) -> list[Event]:
        return self._store.events_for_process(process_guid)

    def ancestors(self, process_guid: str, max_depth: int = 20) -> list[Event]:
        seen: set[str] = {process_guid}
        start = self._process_create(process_guid)
        if start is None or start.parent_guid is None:
            return []
        chain: list[Event] = []
        current = start.parent_guid
        for _ in range(max_depth):
            if current in seen:
                break
            seen.add(current)
            parent = self._process_create(current)
            if parent is None:
                break
            chain.append(parent)
            if parent.parent_guid is None:
                break
            current = parent.parent_guid
        return chain

    def process_tree(
        self,
        process_guid: str,
        max_depth: int = 10,
        max_nodes: int = 500,
    ) -> ProcessNode | None:
        # Host telemetry can contain cycles or enormous fan-out; cap work defensively.
        root = self._process_create(process_guid)
        if root is None:
            return None
        seen: set[str] = {process_guid}
        nodes = 0

        def build(event: Event, depth: int) -> ProcessNode:
            nonlocal nodes
            nodes += 1
            if depth + 1 >= max_depth or nodes >= max_nodes:
                return ProcessNode(event=event, children=())
            guid = event.process_guid
            if guid is None:
                return ProcessNode(event=event, children=())
            kids: list[ProcessNode] = []
            for child_ev in self._store.children_of(guid):
                if nodes >= max_nodes:
                    break
                cg = child_ev.process_guid
                if cg is None or cg in seen:
                    continue
                seen.add(cg)
                kids.append(build(child_ev, depth + 1))
            return ProcessNode(event=event, children=tuple(kids))

        return build(root, 0)

    def _process_create(self, process_guid: str) -> Event | None:
        for ev in self._store.events_for_process(process_guid):
            if ev.category == "process_create":
                return ev
        return None
