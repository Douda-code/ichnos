from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore


@dataclass(frozen=True)
class DetectionChain:
    detection_events: tuple[Event, ...]
    process: Event | None
    process_events: tuple[Event, ...]
    config_changes: tuple[Event, ...]
    coverage_gaps: tuple[Event, ...]
    caveats: tuple[str, ...]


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

    def events_for_source(self, source: str) -> list[Event]:
        return self._store.events_for_source(source)

    def event_time_bounds(self, source: str | None = None) -> tuple[datetime | None, datetime | None]:
        """Return the oldest and newest stored event times for one source or all events."""
        return self._store.event_time_bounds(source)

    def category_counts(self) -> list[tuple[str, int]]:
        """Return sorted (category, count) pairs for stored events."""
        return self._store.category_counts()

    def latest_detail_timestamp(self, source: str, detail_key: str) -> datetime | None:
        """Return the newest UTC timestamp stored under one JSON details key for a source."""
        return self._store.latest_detail_timestamp(source, detail_key)

    def process_end(self, process_guid: str) -> Event | None:
        """Return the earliest recorded termination, if one exists.

        None means no termination was recorded, not that the process is still
        running, because the active Sysmon configuration may omit terminations.
        """
        terminations = [
            event
            for event in self.events_for_process(process_guid)
            if event.category == "process_terminate"
        ]
        if not terminations:
            return None
        return min(terminations, key=lambda event: (event.timestamp, event.event_id))

    def process_for_log_clear(
        self,
        clear_event: Event,
        before_seconds: float = 120.0,
    ) -> Event | None:
        """Match the clear actor by PID and time, not process identity.

        The clear event carries a process start KEY that cannot be compared with
        Sysmon times, so this is a pid-and-time match, not an identity match.
        """
        if clear_event.category != "log_cleared":
            raise ValueError("clear_event must be a log_cleared event")
        raw_pid = clear_event.details.get("client_pid")
        if isinstance(raw_pid, bool):
            return None
        if isinstance(raw_pid, int):
            client_pid = raw_pid
        elif isinstance(raw_pid, str):
            try:
                client_pid = int(raw_pid.strip())
            except ValueError:
                return None
        else:
            return None

        window_start = clear_event.timestamp - timedelta(seconds=before_seconds)
        window_end = clear_event.timestamp + timedelta(microseconds=1)
        candidates = self.events_in_window(
            window_start,
            window_end,
            category="process_create",
        )
        matches = [
            event
            for event in candidates
            if event.pid == client_pid
            and window_start <= event.timestamp <= clear_event.timestamp
        ]
        if not matches:
            return None
        return max(matches, key=lambda event: (event.timestamp, event.event_id))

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

    def process_for_detection(
        self,
        detection: Event,
        tolerance_seconds: float = 2.0,
    ) -> Event | None:
        if detection.pid is None:
            return None
        start_text = detection.details.get("process_start_utc")
        if not start_text:
            return None
        try:
            start_ts = datetime.strptime(start_text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
                tzinfo=timezone.utc,
            )
        except ValueError:
            try:
                start_ts = datetime.strptime(start_text, "%Y-%m-%dT%H:%M:%S.%f").replace(
                    tzinfo=timezone.utc,
                )
            except ValueError:
                return None

        window_start = start_ts - timedelta(seconds=tolerance_seconds)
        window_end = start_ts + timedelta(seconds=tolerance_seconds)
        candidates = self.events_in_window(window_start, window_end, category="process_create")
        matches = [ev for ev in candidates if ev.pid == detection.pid]
        if not matches:
            return None
        return min(matches, key=lambda ev: abs((ev.timestamp - start_ts).total_seconds()))

    def detection_chain(
        self,
        detection: Event,
        after_seconds: float = 300,
        padding_seconds: float = 120,
    ) -> DetectionChain:
        if detection.category not in {"defender_detection", "defender_action"}:
            raise ValueError("detection must be a defender detection or action event")

        detection_id = detection.details.get("detection_id")
        siblings: list[Event] = []
        seen_event_ids: set[str] = set()
        if detection_id is None:
            siblings.append(detection)
        else:
            window_start = detection.timestamp - timedelta(hours=1)
            window_end = detection.timestamp + timedelta(hours=1)
            for category in ("defender_detection", "defender_action"):
                for ev in self.events_in_window(window_start, window_end, category=category):
                    if ev.details.get("detection_id") != detection_id:
                        continue
                    if ev.event_id in seen_event_ids:
                        continue
                    seen_event_ids.add(ev.event_id)
                    siblings.append(ev)
        siblings.sort(key=lambda ev: ev.timestamp)

        process_detection = next(
            (
                ev for ev in siblings
                if ev.pid is not None and ev.details.get("process_start_utc")
            ),
            None,
        )
        process = self.process_for_detection(process_detection) if process_detection else None
        process_events: tuple[Event, ...] = ()
        if process is not None and process.process_guid is not None:
            events = self.events_for_process(process.process_guid)
            process_events = tuple(events[:500])

        if not siblings:
            siblings = [detection]
        chain_start = min(ev.timestamp for ev in siblings)
        chain_end = max(ev.timestamp for ev in siblings)

        threat_id = detection.details.get("threat_id")
        config_changes: list[Event] = []
        if threat_id:
            config_start = chain_start
            config_end = chain_start + timedelta(seconds=after_seconds)
            for ev in self.events_in_window(config_start, config_end, category="defender_config_change"):
                new_value = (ev.details.get("new_value") or "").strip()
                setting = (ev.details.get("setting") or "").strip()
                probe = f"ThreatIDDefaultAction\\{threat_id}"
                if probe in new_value or probe in setting:
                    config_changes.append(ev)
        config_changes = sorted(config_changes, key=lambda ev: ev.timestamp)

        coverage_start = chain_start - timedelta(seconds=padding_seconds)
        coverage_end = chain_end + timedelta(seconds=padding_seconds)
        coverage_gaps = tuple(
            self.events_in_window(coverage_start, coverage_end, category="sensor_health")
        )

        caveats: list[str] = []
        if process is None:
            caveats.append("No Sysmon process matched this detection.")
        if coverage_gaps:
            caveats.append("Sysmon reported dropped events near this time; the evidence may be incomplete.")
        if config_changes:
            caveats.append("A Defender setting for this threat changed, but the event records no user or process, so who changed it is unknown.")

        return DetectionChain(
            detection_events=tuple(siblings),
            process=process,
            process_events=process_events,
            config_changes=tuple(config_changes),
            coverage_gaps=coverage_gaps,
            caveats=tuple(caveats),
        )

    def _process_create(self, process_guid: str) -> Event | None:
        for ev in self._store.events_for_process(process_guid):
            if ev.category == "process_create":
                return ev
        return None
