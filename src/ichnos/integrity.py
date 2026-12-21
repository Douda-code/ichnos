from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from ichnos.schema.event import Event

GENESIS_HASH = "0" * 64
_TS_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    checked: int
    head_hash: str | None
    broken_at: int | None = None
    broken_id: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class IntegrityReport:
    ok: bool
    events: ChainVerification
    audit: ChainVerification
    summary: str


def compute_chain_hash(prev_hash: str, payload: bytes) -> str:
    """Compute SHA-256 link hash binding previous chain hash and canonical record bytes."""
    digest = hashlib.sha256()
    digest.update(prev_hash.encode("ascii"))
    digest.update(b"\x00")
    digest.update(payload)
    return digest.hexdigest()


def serialize_utc(dt: datetime) -> str:
    return dt.strftime(_TS_FMT)


def canonical_event_payload(event: Event) -> bytes:
    """Serialize all Event columns canonically for hash-chain verification."""
    record = {
        "event_id": event.event_id,
        "timestamp": serialize_utc(event.timestamp),
        "host": event.host,
        "source": event.source,
        "category": event.category,
        "source_event_id": event.source_event_id,
        "process_guid": event.process_guid,
        "image": event.image,
        "command_line": event.command_line,
        "user": event.user,
        "parent_guid": event.parent_guid,
        "parent_image": event.parent_image,
        "file_hash": event.file_hash,
        "pid": event.pid,
        "details": event.details,
        "raw": event.raw,
    }
    return json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_audit_payload(
    *,
    time: str,
    caller: str,
    tool: str,
    level: int,
    params_json: str,
    ok: bool,
    error: str | None,
    result_count: int,
) -> bytes:
    """Serialize one audit_log entry canonically for hash-chain verification."""
    record = {
        "time": time,
        "caller": caller,
        "tool": tool,
        "level": int(level),
        "params_json": params_json,
        "ok": bool(ok),
        "error": error,
        "result_count": int(result_count),
    }
    return json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
