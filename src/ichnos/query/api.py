from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import PureWindowsPath

from ichnos.integrity import IntegrityReport
from ichnos.sanitize import normalize_image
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

    def events_for_process(
        self,
        process_guid: str,
        *,
        source: str | None = None,
    ) -> list[Event]:
        """Pivot by exact process-instance GUID, optionally restricted to one source."""
        events = self._store.events_for_process(process_guid)
        return [event for event in events if source is None or event.source == source]

    def events_for_source(
        self,
        source: str,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> list[Event]:
        """Pivot by exact source name, optionally restricted to a [start, end) window."""
        if start is None and end is None:
            return self._store.events_for_source(source)
        candidates = self._window_or_all(start, end)
        return [event for event in candidates if event.source == source]

    def events_for_pid(
        self,
        pid: int,
        start: datetime,
        end: datetime,
        *,
        source: str | None = None,
    ) -> list[Event]:
        """Pivot by PID in a [start, end) window; PID is not process-instance identity."""
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
            raise ValueError("pid must be a non-negative integer")
        events = self._store.events_for_pid(pid, start, end)
        return [event for event in events if source is None or event.source == source]

    def events_for_pid_near(
        self,
        pid: int,
        timestamp: datetime,
        *,
        window_seconds: float = 120.0,
        source: str | None = None,
    ) -> list[Event]:
        """Return PID matches in [timestamp-window, timestamp+window), not an identity join."""
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        window = timedelta(seconds=window_seconds)
        return self.events_for_pid(
            pid,
            timestamp - window,
            timestamp + window,
            source=source,
        )

    def events_for_user(
        self,
        user: str,
        start: datetime,
        end: datetime,
        *,
        source: str | None = None,
    ) -> list[Event]:
        """Pivot by the exact normalized user field in a [start, end) window."""
        if not user.strip():
            raise ValueError("user must not be blank")
        events = self._store.events_for_user(user, start, end)
        return [event for event in events if source is None or event.source == source]

    def event_time_bounds(self, source: str | None = None) -> tuple[datetime | None, datetime | None]:
        """Return the oldest and newest stored event times for one source or all events."""
        return self._store.event_time_bounds(source)

    def category_counts(self) -> list[tuple[str, int]]:
        """Return sorted (category, count) pairs for stored events."""
        return self._store.category_counts()

    def latest_detail_timestamp(self, source: str, detail_key: str) -> datetime | None:
        """Return the newest UTC timestamp stored under one JSON details key for a source."""
        return self._store.latest_detail_timestamp(source, detail_key)

    def collection_runs(self, source: str | None = None, limit: int = 20) -> list[dict[str, object]]:
        """Return recent collection-run metadata records."""
        self._store.require_integrity()
        return self._store.collection_runs(source, limit)

    def latest_config_hash(self, source: str = "sysmon") -> str | None:
        """Return the most recently recorded configuration hash for one source."""
        return self._store.latest_config_hash(source)

    def latest_source_metadata(self, source: str) -> dict[str, object]:
        """Return the latest integrity-checked collection metadata for a source."""
        runs = self.collection_runs(source, limit=1)
        metadata = runs[0].get("source_metadata") if runs else None
        return metadata if isinstance(metadata, dict) else {}

    def verify_integrity(self) -> IntegrityReport:
        """Verify event and audit hash chains without modifying the database."""
        return self._store.verify_integrity()

    def require_integrity(self) -> None:
        self._store.require_integrity()

    def events_for_file(
        self,
        *,
        path: str | None = None,
        file_hash: str | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
        source: str | None = None,
    ) -> list[Event]:
        """Pivot to stored events referencing the same file path/name or file hash."""
        clean_path = (path or "").strip()
        clean_hash = (file_hash or "").strip().casefold()
        if not clean_path and not clean_hash:
            raise ValueError("path or file_hash is required")

        candidates = self._window_or_all(start, end)
        target_path_cf = clean_path.replace("/", "\\").casefold()
        target_name_cf = PureWindowsPath(clean_path).name.casefold() if clean_path else ""
        # Match by filename only when the caller supplied a bare filename without directory separators.
        bare_name_only = bool(clean_path) and ("\\" not in clean_path and "/" not in clean_path)

        matches: list[Event] = []
        for event in candidates:
            if source is not None and event.source != source:
                continue
            if clean_hash and _event_matches_hash(event, clean_hash):
                matches.append(event)
                continue
            if clean_path and _event_matches_file(
                event,
                target_path_cf=target_path_cf,
                target_name_cf=target_name_cf,
                bare_name_only=bare_name_only,
            ):
                matches.append(event)
        return matches

    def events_for_program(
        self,
        program: str,
        start: datetime,
        end: datetime,
        *,
        categories: tuple[str, ...] | None = None,
        source: str | None = None,
    ) -> list[Event]:
        """Pivot by normalized program filename within a time window (weaker than process_guid)."""
        normalized = normalize_image(program)
        if not normalized:
            return []
        target_name = PureWindowsPath(normalized).name.casefold()
        allowed = set(categories) if categories is not None else None
        matches: list[Event] = []
        for event in self.events_in_window(start, end):
            if source is not None and event.source != source:
                continue
            if allowed is not None and event.category not in allowed:
                continue
            event_image = normalize_image(event.image)
            if event_image and PureWindowsPath(event_image).name.casefold() == target_name:
                matches.append(event)
        return matches

    def events_for_destination(
        self,
        *,
        destination: str | None = None,
        port: int | str | None = None,
        start: datetime,
        end: datetime,
        source: str | None = None,
    ) -> list[Event]:
        """Pivot to network, DNS, or WFP events matching a destination address/host or port."""
        dest_cf = (destination or "").strip().casefold()
        port_text = str(port).strip() if port is not None and str(port).strip() else ""
        if not dest_cf and not port_text:
            raise ValueError("destination or port is required")

        network_categories = {"network_connect", "dns_query", "wfp_connection", "wfp_listen"}
        matches: list[Event] = []
        for event in self.events_in_window(start, end):
            if source is not None and event.source != source:
                continue
            if event.category not in network_categories:
                continue
            if dest_cf and not _event_matches_destination(event, dest_cf):
                continue
            if port_text and not _event_matches_port(event, port_text):
                continue
            matches.append(event)
        return matches

    def _window_or_all(
        self,
        start: datetime | None,
        end: datetime | None,
    ) -> list[Event]:
        if start is not None and end is not None:
            return self.events_in_window(start, end)
        oldest, newest = self.event_time_bounds()
        if oldest is None or newest is None:
            return []
        bound_start = start if start is not None else oldest
        bound_end = end if end is not None else (newest + timedelta(microseconds=1))
        if bound_end <= bound_start:
            return []
        return self.events_in_window(bound_start, bound_end)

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
        candidates = self.events_for_pid(client_pid, window_start, window_end)
        matches = [event for event in candidates if event.category == "process_create"]
        if not matches:
            return None
        latest_timestamp = max(event.timestamp for event in matches)
        latest = [event for event in matches if event.timestamp == latest_timestamp]
        identities = {
            event.process_guid.casefold() if event.process_guid else f"event:{event.event_id}"
            for event in latest
        }
        if len(identities) > 1:
            return None
        return min(latest, key=lambda event: event.event_id)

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
        distances = {
            ev.event_id: abs((ev.timestamp - start_ts).total_seconds())
            for ev in matches
        }
        closest_distance = min(distances.values())
        closest = [ev for ev in matches if distances[ev.event_id] == closest_distance]
        identities: set[tuple[str, ...]] = set()
        for event in closest:
            if event.process_guid:
                identities.add(("guid", event.process_guid.casefold()))
                continue
            image = normalize_image(event.image)
            if image or event.file_hash:
                identities.add(
                    (
                        "image",
                        (image or "").casefold(),
                        (event.file_hash or "").casefold(),
                    )
                )
            else:
                identities.add(("event", event.event_id))
        if len(identities) > 1:
            return None
        return min(closest, key=lambda ev: ev.event_id)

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


def _event_matches_hash(event: Event, target_hash_cf: str) -> bool:
    candidates = (
        event.file_hash,
        event.details.get("stream_sha256"),
        event.details.get("MD5"),
        event.details.get("IMPHASH"),
    )
    return any(isinstance(val, str) and val.strip().casefold() == target_hash_cf for val in candidates)


def _event_matches_file(
    event: Event,
    *,
    target_path_cf: str,
    target_name_cf: str,
    bare_name_only: bool,
) -> bool:
    raw_paths = (
        normalize_image(event.image),
        event.details.get("target_file"),
        event.details.get("TargetFilename"),
        event.details.get("file_path"),
        event.details.get("file_name"),
        event.details.get("path"),
    )
    for raw in raw_paths:
        if not isinstance(raw, str) or not raw.strip():
            continue
        cleaned_cf = raw.strip().replace("/", "\\").casefold()
        if cleaned_cf == target_path_cf:
            return True
        if bare_name_only and PureWindowsPath(cleaned_cf).name == target_name_cf:
            return True
    return False


def _event_matches_destination(event: Event, dest_cf: str) -> bool:
    fields = (
        event.details.get("DestinationIp"),
        event.details.get("DestinationHostname"),
        event.details.get("QueryName"),
        event.details.get("dest_address"),
        event.details.get("source_address") if event.category == "wfp_listen" else None,
    )
    return any(isinstance(val, str) and val.strip().casefold() == dest_cf for val in fields)


def _event_matches_port(event: Event, port_text: str) -> bool:
    fields = (
        event.details.get("DestinationPort"),
        event.details.get("dest_port"),
        event.details.get("source_port") if event.category == "wfp_listen" else None,
    )
    return any(val is not None and str(val).strip() == port_text for val in fields)
