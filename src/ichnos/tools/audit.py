from __future__ import annotations

import json
import math
import sqlite3
from datetime import datetime, timezone
from typing import Any

def ensure_audit_table(conn: sqlite3.Connection) -> None:
    """Create or migrate the append-only, hash-chained audit table."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT NOT NULL,
            caller TEXT NOT NULL,
            tool TEXT NOT NULL,
            level INTEGER NOT NULL,
            params_json TEXT NOT NULL,
            ok INTEGER NOT NULL,
            error TEXT,
            result_count INTEGER NOT NULL,
            prev_hash TEXT,
            entry_hash TEXT
        )
        """
    )
    existing = {
        row[1] for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()
    }
    for column in ("prev_hash", "entry_hash"):
        if column not in existing:
            conn.execute(f"ALTER TABLE audit_log ADD COLUMN {column} TEXT")
    conn.commit()


def utc_now_text() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def clean_audit_value(value: Any, seen: set[int] | None = None, depth: int = 0) -> Any:
    """Make nested parameter values JSON-safe and bound every text field."""
    from ichnos.sanitize import clean_text

    if depth >= 10:
        return "[depth limited]"
    active = set() if seen is None else seen
    if isinstance(value, str):
        return clean_text(value, max_len=200)
    if isinstance(value, datetime):
        return value.isoformat(timespec="microseconds")[:200]
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else clean_text(str(value), max_len=200)
    if isinstance(value, dict):
        if id(value) in active:
            return "[circular value]"
        active.add(id(value))
        result = {
            clean_text(str(key), max_len=200): clean_audit_value(item, active, depth + 1)
            for key, item in list(value.items())[:200]
        }
        active.remove(id(value))
        return result
    if isinstance(value, (list, tuple)):
        if id(value) in active:
            return "[circular value]"
        active.add(id(value))
        result = [clean_audit_value(item, active, depth + 1) for item in value[:200]]
        active.remove(id(value))
        return result
    return clean_text(type(value).__name__, max_len=200)


def params_to_json(params: object) -> str:
    cleaned = clean_audit_value(params)
    return json.dumps(cleaned, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
