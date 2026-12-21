from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from ichnos.integrity import (
    GENESIS_HASH,
    ChainVerification,
    IntegrityReport,
    canonical_audit_payload,
    canonical_event_payload,
    compute_chain_hash,
)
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
    raw TEXT NOT NULL,
    chain_seq INTEGER,
    prev_hash TEXT,
    entry_hash TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_process_guid ON events(process_guid);
CREATE INDEX IF NOT EXISTS idx_events_parent_guid ON events(parent_guid);
CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
CREATE TABLE IF NOT EXISTS collection_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collected_at TEXT NOT NULL,
    source TEXT NOT NULL,
    oldest_available TEXT,
    newest_available TEXT,
    config_hash TEXT,
    inserted INTEGER NOT NULL,
    duplicates INTEGER NOT NULL,
    errors_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_collection_runs_source_id ON collection_runs(source, id);
"""

_INSERT = (
    "INSERT INTO events (event_id, timestamp, host, source, category,"
    " source_event_id, process_guid, image, command_line, user, parent_guid,"
    " parent_image, file_hash, pid, details, raw, chain_seq, prev_hash, entry_hash)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_INSERT_NEW = _INSERT + " ON CONFLICT(event_id) DO NOTHING"
_COLS = (
    "event_id, timestamp, host, source, category, source_event_id,"
    " process_guid, image, command_line, user, parent_guid, parent_image,"
    " file_hash, pid, details, raw"
)
_SELECT = "SELECT " + _COLS + " FROM events"
_SELECT_CHAIN = "SELECT " + _COLS + ", chain_seq, prev_hash, entry_hash FROM events"

class SQLiteStore:
    def __init__(self, path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._ensure_event_chain_columns()
        ensure_audit_table(self._conn)

    def _ensure_event_chain_columns(self) -> None:
        existing = {
            row[1] for row in self._conn.execute("PRAGMA table_info(events)").fetchall()
        }
        migrations = (
            ("chain_seq", "INTEGER"),
            ("prev_hash", "TEXT"),
            ("entry_hash", "TEXT"),
        )
        for column, col_type in migrations:
            if column not in existing:
                self._conn.execute(f"ALTER TABLE events ADD COLUMN {column} {col_type}")
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_chain_seq ON events(chain_seq)"
        )
        self._conn.commit()

    def __enter__(self) -> SQLiteStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def _event_chain_tip(self) -> tuple[int, str]:
        row = self._conn.execute(
            "SELECT chain_seq, entry_hash FROM events"
            " WHERE chain_seq IS NOT NULL ORDER BY chain_seq DESC LIMIT 1"
        ).fetchone()
        if row is None or row["entry_hash"] is None:
            return 0, GENESIS_HASH
        return int(row["chain_seq"]), str(row["entry_hash"])

    def add(self, event: Event) -> None:
        with self._conn:
            seq, prev_hash = self._event_chain_tip()
            next_seq = seq + 1
            entry_hash = compute_chain_hash(prev_hash, canonical_event_payload(event))
            self._conn.execute(
                _INSERT,
                (*self._event_to_row(event), next_seq, prev_hash, entry_hash),
            )

    def add_many(self, events: list[Event]) -> None:
        with self._conn:
            seq, prev_hash = self._event_chain_tip()
            rows: list[tuple[object, ...]] = []
            for event in events:
                seq += 1
                entry_hash = compute_chain_hash(prev_hash, canonical_event_payload(event))
                rows.append((*self._event_to_row(event), seq, prev_hash, entry_hash))
                prev_hash = entry_hash
            self._conn.executemany(_INSERT, rows)

    def add_new(self, events: list[Event]) -> tuple[int, int]:
        """Bulk insert with duplicate suppression.

        We intentionally keep strict inserts for `add()` and `add_many()` as-is.
        This helper is for ingest paths where repeated event IDs are expected and
        should be treated as a normal "duplicate"

        Returns the number of rows inserted and the number of duplicates ignored.
        """
        inserted = 0
        with self._conn:
            seq, prev_hash = self._event_chain_tip()
            for event in events:
                next_seq = seq + 1
                entry_hash = compute_chain_hash(prev_hash, canonical_event_payload(event))
                cursor = self._conn.execute(
                    _INSERT_NEW,
                    (*self._event_to_row(event), next_seq, prev_hash, entry_hash),
                )
                if cursor.rowcount == 1:
                    inserted += 1
                    seq = next_seq
                    prev_hash = entry_hash
        return inserted, len(events) - inserted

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
        """Append one bounded, hash-chained tool-call record; no mutation path exists."""
        params: object = entry.get("params", {})
        if "params" not in entry and isinstance(entry.get("params_json"), str):
            try:
                params = json.loads(entry["params_json"])
            except (TypeError, json.JSONDecodeError):
                params = {"unparsed_params": str(entry["params_json"])}
        params_json = params_to_json(params)
        time_val = str(entry["time"])
        caller_val = str(entry["caller"])
        tool_val = str(entry["tool"])
        level_val = int(entry["level"])  # type: ignore[arg-type]
        ok_bool = bool(entry["ok"])
        error_val = str(entry["error"]) if entry.get("error") is not None else None
        count_val = int(entry["result_count"])  # type: ignore[arg-type]

        with self._conn:
            last = self._conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["entry_hash"]) if last is not None and last["entry_hash"] else GENESIS_HASH
            entry_hash = compute_chain_hash(
                prev_hash,
                canonical_audit_payload(
                    time=time_val,
                    caller=caller_val,
                    tool=tool_val,
                    level=level_val,
                    params_json=params_json,
                    ok=ok_bool,
                    error=error_val,
                    result_count=count_val,
                ),
            )
            self._conn.execute(
                """INSERT INTO audit_log
                   (time, caller, tool, level, params_json, ok, error, result_count, prev_hash, entry_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    time_val,
                    caller_val,
                    tool_val,
                    level_val,
                    params_json,
                    1 if ok_bool else 0,
                    error_val,
                    count_val,
                    prev_hash,
                    entry_hash,
                ),
            )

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

    def verify_event_chain(self) -> ChainVerification:
        """Verify the hash chain across every stored event row."""
        rows = self._conn.execute(
            _SELECT_CHAIN + " ORDER BY (chain_seq IS NULL) ASC, chain_seq ASC, rowid ASC"
        ).fetchall()
        if not rows:
            return ChainVerification(ok=True, checked=0, head_hash=None)

        expected_seq = 1
        expected_prev = GENESIS_HASH
        head_hash: str | None = None
        for row in rows:
            seq = row["chain_seq"]
            prev_hash = row["prev_hash"]
            entry_hash = row["entry_hash"]
            event_id = str(row["event_id"])
            if seq is None or prev_hash is None or entry_hash is None:
                return ChainVerification(
                    ok=False,
                    checked=expected_seq - 1,
                    head_hash=head_hash,
                    broken_at=int(seq) if seq is not None else None,
                    broken_id=event_id,
                    reason="missing hash-chain metadata",
                )
            if int(seq) != expected_seq:
                return ChainVerification(
                    ok=False,
                    checked=expected_seq - 1,
                    head_hash=head_hash,
                    broken_at=int(seq),
                    broken_id=event_id,
                    reason="event chain sequence gap or reorder",
                )
            if str(prev_hash) != expected_prev:
                return ChainVerification(
                    ok=False,
                    checked=expected_seq - 1,
                    head_hash=head_hash,
                    broken_at=expected_seq,
                    broken_id=event_id,
                    reason="event chain previous-hash mismatch",
                )
            event = self._row_to_event(row)
            expected_hash = compute_chain_hash(expected_prev, canonical_event_payload(event))
            if str(entry_hash) != expected_hash:
                return ChainVerification(
                    ok=False,
                    checked=expected_seq - 1,
                    head_hash=head_hash,
                    broken_at=expected_seq,
                    broken_id=event_id,
                    reason="event payload hash mismatch",
                )
            head_hash = expected_hash
            expected_prev = expected_hash
            expected_seq += 1

        return ChainVerification(ok=True, checked=len(rows), head_hash=head_hash)

    def verify_audit_chain(self) -> ChainVerification:
        """Verify the hash chain across every stored audit_log row."""
        rows = self._conn.execute(
            """SELECT id, time, caller, tool, level, params_json, ok, error,
                      result_count, prev_hash, entry_hash
               FROM audit_log ORDER BY id ASC"""
        ).fetchall()
        if not rows:
            return ChainVerification(ok=True, checked=0, head_hash=None)

        expected_id = 1
        expected_prev = GENESIS_HASH
        head_hash: str | None = None
        for row in rows:
            row_id = int(row["id"])
            prev_hash = row["prev_hash"]
            entry_hash = row["entry_hash"]
            if prev_hash is None or entry_hash is None:
                return ChainVerification(
                    ok=False,
                    checked=expected_id - 1,
                    head_hash=head_hash,
                    broken_at=row_id,
                    broken_id=str(row_id),
                    reason="missing audit hash-chain metadata",
                )
            if row_id != expected_id:
                return ChainVerification(
                    ok=False,
                    checked=expected_id - 1,
                    head_hash=head_hash,
                    broken_at=row_id,
                    broken_id=str(row_id),
                    reason="audit chain sequence gap or reorder",
                )
            if str(prev_hash) != expected_prev:
                return ChainVerification(
                    ok=False,
                    checked=expected_id - 1,
                    head_hash=head_hash,
                    broken_at=row_id,
                    broken_id=str(row_id),
                    reason="audit chain previous-hash mismatch",
                )
            expected_hash = compute_chain_hash(
                expected_prev,
                canonical_audit_payload(
                    time=str(row["time"]),
                    caller=str(row["caller"]),
                    tool=str(row["tool"]),
                    level=int(row["level"]),
                    params_json=str(row["params_json"]),
                    ok=bool(row["ok"]),
                    error=str(row["error"]) if row["error"] is not None else None,
                    result_count=int(row["result_count"]),
                ),
            )
            if str(entry_hash) != expected_hash:
                return ChainVerification(
                    ok=False,
                    checked=expected_id - 1,
                    head_hash=head_hash,
                    broken_at=row_id,
                    broken_id=str(row_id),
                    reason="audit payload hash mismatch",
                )
            head_hash = expected_hash
            expected_prev = expected_hash
            expected_id += 1

        return ChainVerification(ok=True, checked=len(rows), head_hash=head_hash)

    def verify_integrity(self) -> IntegrityReport:
        """Verify both event and audit hash chains."""
        events = self.verify_event_chain()
        audit = self.verify_audit_chain()
        if events.ok and audit.ok:
            return IntegrityReport(
                ok=True,
                events=events,
                audit=audit,
                summary=f"verified ({events.checked} events, {audit.checked} audit entries)",
            )
        issues: list[str] = []
        if not events.ok:
            issues.append(f"events chain failed ({events.reason} at {events.broken_id})")
        if not audit.ok:
            issues.append(f"audit chain failed ({audit.reason} at {audit.broken_id})")
        return IntegrityReport(
            ok=False,
            events=events,
            audit=audit,
            summary="; ".join(issues),
        )

    def record_collection_run(
        self,
        *,
        source: str,
        collected_at: datetime,
        oldest_available: datetime | None,
        newest_available: datetime | None,
        config_hash: str | None,
        inserted: int,
        duplicates: int,
        errors: list[str] | tuple[str, ...] = (),
    ) -> None:
        """Append metadata for one collection run (oldest record, config hash, counts)."""
        _require_utc_window(collected_at)
        if oldest_available is not None:
            _require_utc_window(oldest_available)
        if newest_available is not None:
            _require_utc_window(newest_available)
        with self._conn:
            self._conn.execute(
                """INSERT INTO collection_runs
                   (collected_at, source, oldest_available, newest_available,
                    config_hash, inserted, duplicates, errors_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    _serialize_ts(collected_at),
                    source,
                    _serialize_ts(oldest_available) if oldest_available else None,
                    _serialize_ts(newest_available) if newest_available else None,
                    config_hash,
                    int(inserted),
                    int(duplicates),
                    json.dumps([str(err)[:300] for err in list(errors)[:20]]),
                ),
            )

    def collection_runs(
        self,
        source: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, object]]:
        """Return recent collection runs newest first."""
        bounded_limit = max(0, min(int(limit), 500))
        if source is None:
            rows = self._conn.execute(
                """SELECT id, collected_at, source, oldest_available, newest_available,
                          config_hash, inserted, duplicates, errors_json
                   FROM collection_runs ORDER BY id DESC LIMIT ?""",
                (bounded_limit,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """SELECT id, collected_at, source, oldest_available, newest_available,
                          config_hash, inserted, duplicates, errors_json
                   FROM collection_runs WHERE source = ? ORDER BY id DESC LIMIT ?""",
                (source, bounded_limit),
            ).fetchall()
        return [
            {
                "id": int(row["id"]),
                "collected_at": _parse_ts(row["collected_at"]),
                "source": str(row["source"]),
                "oldest_available": _parse_ts(row["oldest_available"]) if row["oldest_available"] else None,
                "newest_available": _parse_ts(row["newest_available"]) if row["newest_available"] else None,
                "config_hash": str(row["config_hash"]) if row["config_hash"] else None,
                "inserted": int(row["inserted"]),
                "duplicates": int(row["duplicates"]),
                "errors": list(json.loads(row["errors_json"])),
            }
            for row in rows
        ]

    def latest_config_hash(self, source: str = "sysmon") -> str | None:
        """Return the most recently recorded non-empty configuration hash for a source."""
        row = self._conn.execute(
            """SELECT config_hash FROM collection_runs
               WHERE source = ? AND config_hash IS NOT NULL AND config_hash != ''
               ORDER BY id DESC LIMIT 1""",
            (source,),
        ).fetchone()
        return str(row["config_hash"]) if row is not None else None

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
