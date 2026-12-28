from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Iterator

from ichnos.integrity import (
    GENESIS_HASH,
    ChainVerification,
    IntegrityError,
    IntegrityReport,
    canonical_audit_payload,
    canonical_collection_run_payload,
    canonical_event_payload,
    compute_chain_hash,
    make_trusted_export,
    verify_trusted_export,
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
CREATE INDEX IF NOT EXISTS idx_events_pid_timestamp ON events(pid, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_user_timestamp ON events(user, timestamp);
CREATE TABLE IF NOT EXISTS collection_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collected_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    source TEXT NOT NULL,
    oldest_available TEXT,
    newest_available TEXT,
    recording_start TEXT,
    recording_end TEXT,
    status TEXT NOT NULL DEFAULT 'success',
    config_hash TEXT,
    inserted INTEGER NOT NULL,
    duplicates INTEGER NOT NULL,
    errors_json TEXT NOT NULL,
    source_metadata_json TEXT,
    prev_hash TEXT,
    entry_hash TEXT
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


_LOCKS_GUARD = threading.Lock()
_COLLECTION_LOCKS: dict[str, threading.RLock] = {}


@contextmanager
def _process_file_lock(path: Path, timeout: float = 30.0) -> Iterator[None]:
    """Acquire an exclusive advisory lock shared by processes using this database."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as lock_file:
        if lock_file.seek(0, 2) == 0:
            lock_file.write(b"\0")
            lock_file.flush()

        deadline = time.monotonic() + timeout
        locked = False
        if os.name == "nt":
            import msvcrt

            while not locked:
                lock_file.seek(0)
                try:
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("timed out waiting for the collection lock")
                    time.sleep(0.05)
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
            return

        import fcntl

        while not locked:
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("timed out waiting for the collection lock")
                time.sleep(0.05)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


class SQLiteStore:
    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._conn = sqlite3.connect(path, timeout=30.0)
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._ensure_event_chain_columns()
        self._ensure_collection_run_columns()
        ensure_audit_table(self._conn)
        lock_key = (
            str(Path(path).expanduser().resolve())
            if path != ":memory:"
            else f":memory:{id(self)}"
        )
        self._process_collection_lock = (
            Path(f"{lock_key}.collection.lock") if path != ":memory:" else None
        )
        with _LOCKS_GUARD:
            self._collection_lock = _COLLECTION_LOCKS.setdefault(
                lock_key, threading.RLock()
            )
        self._integrity_cache: tuple[tuple[int, int], IntegrityReport] | None = None
        self._trusted_changes_since_integrity = 0

    @contextmanager
    def _write_transaction(self) -> Iterator[None]:
        self._conn.execute("BEGIN IMMEDIATE")
        before_changes = int(self._conn.execute("SELECT total_changes()").fetchone()[0])
        try:
            yield
        except BaseException:
            self._conn.rollback()
            raise
        else:
            self._conn.commit()
            if self._integrity_cache is not None:
                after_changes = int(self._conn.execute("SELECT total_changes()").fetchone()[0])
                self._trusted_changes_since_integrity += after_changes - before_changes

    @contextmanager
    def collection_lock(self) -> Iterator[None]:
        """Serialize collection runs sharing this database across threads and processes."""
        with self._collection_lock:
            if self._process_collection_lock is None:
                yield
            else:
                with _process_file_lock(self._process_collection_lock):
                    yield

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

    def _ensure_collection_run_columns(self) -> None:
        existing = {
            row[1]
            for row in self._conn.execute("PRAGMA table_info(collection_runs)").fetchall()
        }
        migrations = (
            ("started_at", "TEXT"),
            ("completed_at", "TEXT"),
            ("recording_start", "TEXT"),
            ("recording_end", "TEXT"),
            ("status", "TEXT"),
            ("prev_hash", "TEXT"),
            ("entry_hash", "TEXT"),
            ("source_metadata_json", "TEXT"),
        )
        for column, col_type in migrations:
            if column not in existing:
                self._conn.execute(f"ALTER TABLE collection_runs ADD COLUMN {column} {col_type}")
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
        with self._write_transaction():
            seq, prev_hash = self._event_chain_tip()
            next_seq = seq + 1
            entry_hash = compute_chain_hash(prev_hash, canonical_event_payload(event))
            self._conn.execute(
                _INSERT,
                (*self._event_to_row(event), next_seq, prev_hash, entry_hash),
            )

    def add_many(self, events: list[Event]) -> None:
        with self._write_transaction():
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
        with self._write_transaction():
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

    def events_for_pid(self, pid: int, start: datetime, end: datetime) -> list[Event]:
        _require_utc_window(start)
        _require_utc_window(end)
        if end <= start:
            return []
        rows = self._conn.execute(
            _SELECT
            + " WHERE pid = ? AND timestamp >= ? AND timestamp < ?"
            + " ORDER BY timestamp ASC, event_id ASC",
            (pid, _serialize_ts(start), _serialize_ts(end)),
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def events_for_user(self, user: str, start: datetime, end: datetime) -> list[Event]:
        _require_utc_window(start)
        _require_utc_window(end)
        if end <= start:
            return []
        rows = self._conn.execute(
            _SELECT
            + " WHERE user = ? AND timestamp >= ? AND timestamp < ?"
            + " ORDER BY timestamp ASC, event_id ASC",
            (user, _serialize_ts(start), _serialize_ts(end)),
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

        with self._write_transaction():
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
        return self._verify_event_chain_from(0, GENESIS_HASH)

    def _verify_event_chain_from(self, checked: int, previous_hash: str) -> ChainVerification:
        """Verify event rows appended after a previously verified chain prefix."""
        rows = self._conn.execute(
            _SELECT_CHAIN
            + " WHERE chain_seq > ? OR chain_seq IS NULL"
            + " ORDER BY (chain_seq IS NULL) ASC, chain_seq ASC, rowid ASC",
            (checked,),
        ).fetchall()
        expected_seq = checked + 1
        expected_prev = previous_hash
        head_hash: str | None = previous_hash if checked else None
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

        return ChainVerification(ok=True, checked=expected_seq - 1, head_hash=head_hash)

    def verify_audit_chain(self) -> ChainVerification:
        """Verify the hash chain across every stored audit_log row."""
        return self._verify_audit_chain_from(0, GENESIS_HASH)

    def _verify_audit_chain_from(self, checked: int, previous_hash: str) -> ChainVerification:
        """Verify audit rows appended after a previously verified chain prefix."""
        rows = self._conn.execute(
            """SELECT id, time, caller, tool, level, params_json, ok, error,
                      result_count, prev_hash, entry_hash
               FROM audit_log WHERE id > ? ORDER BY id ASC""",
            (checked,),
        ).fetchall()
        expected_id = checked + 1
        expected_prev = previous_hash
        head_hash: str | None = previous_hash if checked else None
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

        return ChainVerification(ok=True, checked=expected_id - 1, head_hash=head_hash)

    def verify_collection_run_chain(self) -> ChainVerification:
        """Verify the append-only hash chain across collection-run metadata."""
        return self._verify_collection_run_chain_from(0, GENESIS_HASH)

    def _verify_collection_run_chain_from(self, checked: int, previous_hash: str) -> ChainVerification:
        """Verify collection runs appended after a previously verified chain prefix."""
        rows = self._conn.execute(
            """SELECT id, collected_at, started_at, completed_at, source,
                      oldest_available, newest_available, recording_start,
                      recording_end, status, config_hash, inserted, duplicates,
                      errors_json, source_metadata_json, prev_hash, entry_hash
               FROM collection_runs WHERE id > ? ORDER BY id ASC""",
            (checked,),
        ).fetchall()
        expected_id = checked + 1
        expected_prev = previous_hash
        head_hash: str | None = previous_hash if checked else None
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
                    reason="missing collection-run hash-chain metadata",
                )
            if row_id != expected_id:
                return ChainVerification(
                    ok=False,
                    checked=expected_id - 1,
                    head_hash=head_hash,
                    broken_at=row_id,
                    broken_id=str(row_id),
                    reason="collection-run chain sequence gap or reorder",
                )
            if str(prev_hash) != expected_prev:
                return ChainVerification(
                    ok=False,
                    checked=expected_id - 1,
                    head_hash=head_hash,
                    broken_at=row_id,
                    broken_id=str(row_id),
                    reason="collection-run chain previous-hash mismatch",
                )
            expected_hash = compute_chain_hash(
                expected_prev,
                canonical_collection_run_payload(
                    collected_at=str(row["collected_at"]),
                    started_at=str(row["started_at"] or row["collected_at"]),
                    completed_at=str(row["completed_at"] or row["collected_at"]),
                    source=str(row["source"]),
                    oldest_available=str(row["oldest_available"]) if row["oldest_available"] else None,
                    newest_available=str(row["newest_available"]) if row["newest_available"] else None,
                    recording_start=str(row["recording_start"]) if row["recording_start"] else None,
                    recording_end=str(row["recording_end"]) if row["recording_end"] else None,
                    status=str(row["status"] or "success"),
                    config_hash=str(row["config_hash"]) if row["config_hash"] else None,
                    inserted=int(row["inserted"]),
                    duplicates=int(row["duplicates"]),
                    errors_json=str(row["errors_json"]),
                    source_metadata_json=str(row["source_metadata_json"]) if row["source_metadata_json"] is not None else None,
                ),
            )
            if str(entry_hash) != expected_hash:
                return ChainVerification(
                    ok=False,
                    checked=expected_id - 1,
                    head_hash=head_hash,
                    broken_at=row_id,
                    broken_id=str(row_id),
                    reason="collection-run payload hash mismatch",
                )
            head_hash = expected_hash
            expected_prev = expected_hash
            expected_id += 1

        return ChainVerification(ok=True, checked=expected_id - 1, head_hash=head_hash)

    def verify_integrity(self) -> IntegrityReport:
        """Verify event, audit, and collection-run hash chains."""
        cache_key = (
            int(self._conn.execute("SELECT total_changes()").fetchone()[0]),
            int(self._conn.execute("PRAGMA data_version").fetchone()[0]),
        )
        if self._integrity_cache is not None and self._integrity_cache[0] == cache_key:
            return self._integrity_cache[1]
        can_verify_appends = (
            self._integrity_cache is not None
            and cache_key[1] == self._integrity_cache[0][1]
            and cache_key[0] - self._integrity_cache[0][0] == self._trusted_changes_since_integrity
            and self._integrity_cache[1].ok
        )
        if can_verify_appends:
            previous = self._integrity_cache[1]
            events = self._verify_event_chain_from(previous.events.checked, previous.events.head_hash or GENESIS_HASH)
            audit = self._verify_audit_chain_from(previous.audit.checked, previous.audit.head_hash or GENESIS_HASH)
            collection_runs = self._verify_collection_run_chain_from(
                previous.collection_runs.checked,
                previous.collection_runs.head_hash or GENESIS_HASH,
            )
        else:
            events = self.verify_event_chain()
            audit = self.verify_audit_chain()
            collection_runs = self.verify_collection_run_chain()
        if events.ok and audit.ok and collection_runs.ok:
            report = IntegrityReport(
                ok=True,
                events=events,
                audit=audit,
                collection_runs=collection_runs,
                summary=(
                    f"verified ({events.checked} events, {audit.checked} audit entries, "
                    f"{collection_runs.checked} collection runs)"
                ),
            )
            self._integrity_cache = (cache_key, report)
            self._trusted_changes_since_integrity = 0
            return report
        issues: list[str] = []
        if not events.ok:
            issues.append(f"events chain failed ({events.reason} at {events.broken_id})")
        if not audit.ok:
            issues.append(f"audit chain failed ({audit.reason} at {audit.broken_id})")
        if not collection_runs.ok:
            issues.append(
                f"collection-run chain failed ({collection_runs.reason} at {collection_runs.broken_id})"
            )
        report = IntegrityReport(
            ok=False,
            events=events,
            audit=audit,
            collection_runs=collection_runs,
            summary="; ".join(issues),
        )
        self._integrity_cache = (cache_key, report)
        self._trusted_changes_since_integrity = 0
        return report

    def require_integrity(self) -> None:
        """Raise an explicit error unless every protected record chain is valid."""
        report = self.verify_integrity()
        if not report.ok:
            raise IntegrityError(f"evidence integrity failure: {report.summary}")

    def create_trusted_export(self, path: str | Path, key: str | bytes) -> dict[str, object]:
        """Create an HMAC-signed external checkpoint of all in-database chain tips."""
        report = self.verify_integrity()
        if not report.ok:
            raise IntegrityError(f"refusing to export unverified evidence: {report.summary}")
        document = make_trusted_export(
            key=key,
            event_count=report.events.checked,
            event_head=report.events.head_hash,
            audit_count=report.audit.checked,
            audit_head=report.audit.head_hash,
            collection_count=report.collection_runs.checked,
            collection_head=report.collection_runs.head_hash,
            created_at=datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        )
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return document

    def verify_trusted_export(self, path: str | Path, key: str | bytes) -> tuple[bool, str]:
        """Verify an external HMAC checkpoint against a verified live-chain prefix."""
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return False, f"cannot read trusted export: {type(exc).__name__}"
        if not isinstance(document, dict):
            return False, "trusted export must contain a JSON object"
        signed, reason = verify_trusted_export(document, key=key)
        if not signed:
            return False, reason
        report = self.verify_integrity()
        if not report.ok:
            return False, f"live database integrity failure: {report.summary}"
        chains = (
            ("event", "events", "chain_seq", report.events, "event_count", "event_head"),
            ("audit", "audit_log", "id", report.audit, "audit_count", "audit_head"),
            (
                "collection-run",
                "collection_runs",
                "id",
                report.collection_runs,
                "collection_count",
                "collection_head",
            ),
        )
        for label, table, sequence, verified, count_key, head_key in chains:
            count = int(document[count_key])
            if count > verified.checked:
                return False, f"trusted export is ahead of the live {label} chain"
            if count == 0:
                prefix_head = None
            else:
                row = self._conn.execute(
                    f"SELECT entry_hash FROM {table} WHERE {sequence} = ?",
                    (count,),
                ).fetchone()
                prefix_head = str(row["entry_hash"]) if row is not None else None
            if document[head_key] != prefix_head:
                return False, f"trusted export {label} prefix mismatch"
        return True, "trusted export and live database prefix verified"

    # Explicit aliases for callers that prefer checkpoint/export terminology.
    def create_external_checkpoint(self, path: str | Path, key: str | bytes) -> dict[str, object]:
        return self.create_trusted_export(path, key)

    def export_trusted_checkpoint(self, path: str | Path, key: str | bytes) -> dict[str, object]:
        return self.create_trusted_export(path, key)

    def verify_external_checkpoint(self, path: str | Path, key: str | bytes) -> tuple[bool, str]:
        return self.verify_trusted_export(path, key)

    def verify_trusted_checkpoint(self, path: str | Path, key: str | bytes) -> tuple[bool, str]:
        return self.verify_trusted_export(path, key)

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
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
        recording_start: datetime | None = None,
        recording_end: datetime | None = None,
        status: str | None = None,
        source_metadata: dict[str, object] | None = None,
    ) -> None:
        """Append collection outcome and the source-specific interval read by the run."""
        _require_utc_window(collected_at)
        started_at = started_at or collected_at
        completed_at = completed_at or collected_at
        recording_start = recording_start if recording_start is not None else started_at
        recording_end = recording_end if recording_end is not None else completed_at
        for value in (
            started_at,
            completed_at,
            oldest_available,
            newest_available,
            recording_start,
            recording_end,
        ):
            if value is not None:
                _require_utc_window(value)
        if completed_at < started_at:
            raise ValueError("collection completion must not precede its start")
        if (
            recording_start is not None
            and recording_end is not None
            and recording_end < recording_start
        ):
            raise ValueError("recording interval end must not precede its start")
        normalized_errors = [str(err)[:300] for err in list(errors)[:20]]
        run_status = status or ("failed" if normalized_errors else "success")
        if run_status not in {"success", "failed"}:
            raise ValueError("collection run status must be 'success' or 'failed'")
        with self._write_transaction():
            last = self._conn.execute(
                "SELECT entry_hash FROM collection_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["entry_hash"]) if last is not None and last["entry_hash"] else GENESIS_HASH
            collected_text = _serialize_ts(collected_at)
            started_text = _serialize_ts(started_at)
            completed_text = _serialize_ts(completed_at)
            oldest_text = _serialize_ts(oldest_available) if oldest_available else None
            newest_text = _serialize_ts(newest_available) if newest_available else None
            recording_start_text = _serialize_ts(recording_start) if recording_start else None
            recording_end_text = _serialize_ts(recording_end) if recording_end else None
            errors_json = json.dumps(normalized_errors)
            source_metadata_json = (
                json.dumps(source_metadata, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
                if source_metadata is not None
                else None
            )
            if source_metadata_json is not None and len(source_metadata_json) > 32768:
                raise ValueError("collection source metadata exceeds 32768 characters")
            entry_hash = compute_chain_hash(
                prev_hash,
                canonical_collection_run_payload(
                    collected_at=collected_text,
                    started_at=started_text,
                    completed_at=completed_text,
                    source=source,
                    oldest_available=oldest_text,
                    newest_available=newest_text,
                    recording_start=recording_start_text,
                    recording_end=recording_end_text,
                    status=run_status,
                    config_hash=config_hash,
                    inserted=int(inserted),
                    duplicates=int(duplicates),
                    errors_json=errors_json,
                    source_metadata_json=source_metadata_json,
                ),
            )
            self._conn.execute(
                """INSERT INTO collection_runs
                   (collected_at, started_at, completed_at, source, oldest_available,
                    newest_available, recording_start, recording_end, status,
                    config_hash, inserted, duplicates, errors_json, source_metadata_json, prev_hash, entry_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    collected_text,
                    started_text,
                    completed_text,
                    source,
                    oldest_text,
                    newest_text,
                    recording_start_text,
                    recording_end_text,
                    run_status,
                    config_hash,
                    int(inserted),
                    int(duplicates),
                    errors_json,
                    source_metadata_json,
                    prev_hash,
                    entry_hash,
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
                """SELECT id, collected_at, started_at, completed_at, source,
                          oldest_available, newest_available, recording_start,
                          recording_end, status, config_hash, inserted, duplicates, errors_json, source_metadata_json
                   FROM collection_runs ORDER BY id DESC LIMIT ?""",
                (bounded_limit,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """SELECT id, collected_at, started_at, completed_at, source,
                          oldest_available, newest_available, recording_start,
                          recording_end, status, config_hash, inserted, duplicates, errors_json, source_metadata_json
                   FROM collection_runs WHERE source = ? ORDER BY id DESC LIMIT ?""",
                (source, bounded_limit),
            ).fetchall()
        results: list[dict[str, object]] = []
        for row in rows:
            errors = list(json.loads(row["errors_json"]))
            collected_at = _parse_ts(row["collected_at"])
            results.append({
                "id": int(row["id"]),
                "collected_at": collected_at,
                "started_at": _parse_ts(row["started_at"]) if row["started_at"] else collected_at,
                "completed_at": _parse_ts(row["completed_at"]) if row["completed_at"] else collected_at,
                "source": str(row["source"]),
                "oldest_available": _parse_ts(row["oldest_available"]) if row["oldest_available"] else None,
                "newest_available": _parse_ts(row["newest_available"]) if row["newest_available"] else None,
                "recording_start": _parse_ts(row["recording_start"]) if row["recording_start"] else None,
                "recording_end": _parse_ts(row["recording_end"]) if row["recording_end"] else None,
                "status": str(row["status"]) if row["status"] else ("failed" if errors else "success"),
                "config_hash": str(row["config_hash"]) if row["config_hash"] else None,
                "inserted": int(row["inserted"]),
                "duplicates": int(row["duplicates"]),
                "errors": errors,
                "source_metadata": json.loads(row["source_metadata_json"]) if row["source_metadata_json"] else {},
            })
        return results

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
