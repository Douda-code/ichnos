from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from ichnos.schema.event import Event
from ichnos.tools.audit import ensure_audit_table, params_to_json

# Single canonical UTC wire format: lexicographic order == time order.
_TS_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"

def _serialize_ts(dt: datetime) -> str:
    return dt.strftime(_TS_FMT)

def _parse_ts(text: str) -> datetime:
    return datetime.strptime(text, _TS_FMT).replace(tzinfo=timezone.utc)

def _require_utc_window(dt: datetime) -> None:
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        raise ValueError("window bounds must be UTC timezone-aware datetimes")


_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    source TEXT NOT NULL,
    category TEXT NOT NULL,
    source_event_id INTEGER NOT NULL,
    process_guid TEXT,
    image TEXT,
    command_line TEXT,
    user TEXT,
    parent_guid TEXT,
    parent_image TEXT,
    file_hash TEXT,
    pid INTEGER,
    details TEXT NOT NULL,
    raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_process_guid ON events(process_guid);
CREATE INDEX IF NOT EXISTS idx_events_parent_guid ON events(parent_guid);
CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
"""

_INSERT = (
    "INSERT INTO events (event_id, timestamp, host, source, category,"
    " source_event_id, process_guid, image, command_line, user, parent_guid,"
    " parent_image, file_hash, pid, details, raw)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_INSERT_NEW = _INSERT + " ON CONFLICT(event_id) DO NOTHING"
_COLS = (
    "event_id, timestamp, host, source, category, source_event_id,"
    " process_guid, image, command_line, user, parent_guid, parent_image,"
    " file_hash, pid, details, raw"
)
_SELECT = "SELECT " + _COLS + " FROM events"

class SQLiteStore:
    def __init__(self, path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        ensure_audit_table(self._conn)

    def __enter__(self) -> SQLiteStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def add(self, event: Event) -> None:
        self._conn.execute(_INSERT, self._event_to_row(event))
        self._conn.commit()

    def add_many(self, events: list[Event]) -> None:
        rows = [self._event_to_row(e) for e in events]
        with self._conn:
            self._conn.executemany(_INSERT, rows)

    def add_new(self, events: list[Event]) -> tuple[int, int]:
        """Bulk insert with duplicate suppression.

        We intentionally keep strict inserts for `add()` and `add_many()` as-is.
        This helper is for ingest paths where repeated event IDs are expected and
        should be treated as a normal "duplicate"

        Returns the number of rows inserted and the number of duplicates ignored.
        """
        rows = [self._event_to_row(e) for e in events]
        with self._conn:
            cursor = self._conn.executemany(_INSERT_NEW, rows)
            count = cursor.rowcount
        return count, len(rows) - count

    def get(self, event_id: str) -> Event | None:
        row = self._conn.execute(
            _SELECT + " WHERE event_id = ?", (event_id,)
        ).fetchone()
        return self._row_to_event(row) if row else None

    def events_in_window(
        self,
        start: datetime,
        end: datetime,
        category: str | None = None,
    ) -> list[Event]:
        _require_utc_window(start)
        _require_utc_window(end)
        start_t, end_t = _serialize_ts(start), _serialize_ts(end)
        where = " WHERE timestamp >= ? AND timestamp < ?"
        params: tuple[object, ...] = (start_t, end_t)
        if category is not None:
            where += " AND category = ?"
            params = (start_t, end_t, category)
        rows = self._conn.execute(
            _SELECT + where + " ORDER BY timestamp ASC", params
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def events_for_process(self, process_guid: str) -> list[Event]:
        rows = self._conn.execute(
            _SELECT + " WHERE process_guid = ? ORDER BY timestamp ASC",
            (process_guid,),
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def events_for_source(self, source: str) -> list[Event]:
        rows = self._conn.execute(
            _SELECT + " WHERE source = ? ORDER BY timestamp ASC",
            (source,),
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def event_time_bounds(self, source: str | None = None) -> tuple[datetime | None, datetime | None]:
        if source is None:
            row = self._conn.execute("SELECT MIN(timestamp), MAX(timestamp) FROM events").fetchone()
        else:
            row = self._conn.execute(
                "SELECT MIN(timestamp), MAX(timestamp) FROM events WHERE source = ?",
                (source,),
            ).fetchone()
        oldest, newest = row[0], row[1]
        return (
            _parse_ts(oldest) if oldest is not None else None,
            _parse_ts(newest) if newest is not None else None,
        )

    def category_counts(self) -> list[tuple[str, int]]:
        rows = self._conn.execute(
            "SELECT category, COUNT(*) FROM events GROUP BY category ORDER BY category"
        ).fetchall()
        return [(str(row[0]), int(row[1])) for row in rows]

    def latest_detail_timestamp(self, source: str, detail_key: str) -> datetime | None:
        if not detail_key.isidentifier():
            raise ValueError(f"invalid detail_key: {detail_key!r}")
        json_path = f"$.{detail_key}"
        rows = self._conn.execute(
            "SELECT DISTINCT json_extract(details, ?) FROM events"
            " WHERE source = ? AND json_extract(details, ?) IS NOT NULL",
            (json_path, source, json_path),
        ).fetchall()
        parsed: list[datetime] = []
        for row in rows:
            value = row[0]
            if not isinstance(value, str) or not value:
                continue
            try:
                dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                continue
            if dt.tzinfo is not None and dt.utcoffset() == timedelta(0):
                parsed.append(dt)
        return max(parsed, default=None)

    def audit_append(self, entry: dict[str, object]) -> None:
        """Append one bounded tool-call record; this API exposes no mutation path."""
        params: object = entry.get("params", {})
        if "params" not in entry and isinstance(entry.get("params_json"), str):
            try:
                params = json.loads(entry["params_json"])
            except (TypeError, json.JSONDecodeError):
                params = {"unparsed_params": str(entry["params_json"])}
        self._conn.execute(
            """INSERT INTO audit_log
               (time, caller, tool, level, params_json, ok, error, result_count)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                entry["time"],
                entry["caller"],
                entry["tool"],
                entry["level"],
                params_to_json(params),
                1 if entry["ok"] else 0,
                entry.get("error"),
                entry["result_count"],
            ),
        )
        self._conn.commit()

    def audit_list(self, limit: int = 20) -> list[dict[str, object]]:
        bounded_limit = max(0, min(int(limit), 1000))
        rows = self._conn.execute(
            """SELECT id, time, caller, tool, level, params_json, ok, error, result_count
               FROM audit_log ORDER BY id DESC LIMIT ?""",
            (bounded_limit,),
        ).fetchall()
        return [
            {
                "id": row["id"],
                "time": row["time"],
                "caller": row["caller"],
                "tool": row["tool"],
                "level": row["level"],
                "params_json": row["params_json"],
                "ok": bool(row["ok"]),
                "error": row["error"],
                "result_count": row["result_count"],
            }
            for row in rows
        ]

    def children_of(self, parent_guid: str) -> list[Event]:
        rows = self._conn.execute(
            _SELECT + " WHERE parent_guid = ? AND category = ? ORDER BY timestamp ASC",
            (parent_guid, "process_create"),
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    @staticmethod
    def _event_to_row(event: Event) -> tuple[object, ...]:
        return (
            event.event_id,
            _serialize_ts(event.timestamp),
            event.host,
            event.source,
            event.category,
            event.source_event_id,
            event.process_guid,
            event.image,
            event.command_line,
            event.user,
            event.parent_guid,
            event.parent_image,
            event.file_hash,
            event.pid,
            json.dumps(event.details),
            event.raw,
        )

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> Event:
        return Event(
            event_id=row["event_id"],
            timestamp=_parse_ts(row["timestamp"]),
            host=row["host"],
            source=row["source"],
            category=row["category"],
            source_event_id=row["source_event_id"],
            process_guid=row["process_guid"],
            pid=row["pid"],
            image=row["image"],
            command_line=row["command_line"],
            user=row["user"],
            parent_guid=row["parent_guid"],
            parent_image=row["parent_image"],
            file_hash=row["file_hash"],
            details=json.loads(row["details"]),
            raw=row["raw"],
        )
