from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from dataclasses import dataclass
from datetime import datetime
from typing import Mapping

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
    collection_runs: ChainVerification
    summary: str


class IntegrityError(RuntimeError):
    """Raised before stored evidence is exposed after integrity verification fails."""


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


def canonical_collection_run_payload(
    *,
    collected_at: str,
    started_at: str,
    completed_at: str,
    source: str,
    oldest_available: str | None,
    newest_available: str | None,
    recording_start: str | None,
    recording_end: str | None,
    status: str,
    config_hash: str | None,
    inserted: int,
    duplicates: int,
    errors_json: str,
    source_metadata_json: str | None = None,
) -> bytes:
    """Serialize one collection_runs entry canonically for hash-chain verification."""
    record = {
        "collected_at": collected_at,
        "started_at": started_at,
        "completed_at": completed_at,
        "source": source,
        "oldest_available": oldest_available,
        "newest_available": newest_available,
        "recording_start": recording_start,
        "recording_end": recording_end,
        "status": status,
        "config_hash": config_hash,
        "inserted": int(inserted),
        "duplicates": int(duplicates),
        "errors_json": errors_json,
    }
    if source_metadata_json is not None:
        record["source_metadata_json"] = source_metadata_json
    return json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _canonical_json(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")


def make_trusted_export(
    *,
    key: str | bytes,
    event_count: int,
    event_head: str | None,
    audit_count: int,
    audit_head: str | None,
    collection_count: int,
    collection_head: str | None,
    created_at: str,
) -> dict[str, object]:
    """Create an externally verifiable HMAC checkpoint of all integrity chain tips."""
    manifest: dict[str, object] = {
        "format": "ichnos-trusted-export/v1",
        "created_at": created_at,
        "event_count": int(event_count),
        "event_head": event_head,
        "audit_count": int(audit_count),
        "audit_head": audit_head,
        "collection_count": int(collection_count),
        "collection_head": collection_head,
    }
    secret = key.encode("utf-8") if isinstance(key, str) else key
    if not secret:
        raise ValueError("trusted export key must not be empty")
    manifest["hmac_sha256"] = hmac.new(secret, _canonical_json(manifest), hashlib.sha256).hexdigest()
    return manifest


def verify_trusted_export(document: Mapping[str, object], *, key: str | bytes) -> tuple[bool, str]:
    """Verify an export's HMAC and basic manifest shape."""
    if document.get("format") != "ichnos-trusted-export/v1":
        return False, "unsupported trusted export format"
    signature = document.get("hmac_sha256")
    if not isinstance(signature, str):
        return False, "trusted export is missing its HMAC"
    secret = key.encode("utf-8") if isinstance(key, str) else key
    if not secret:
        return False, "trusted export key must not be empty"
    manifest = dict(document)
    supplied = str(manifest.pop("hmac_sha256"))
    expected = hmac.new(secret, _canonical_json(manifest), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(supplied, expected):
        return False, "trusted export HMAC mismatch"
    for field in ("event_count", "audit_count", "collection_count"):
        value = document.get(field)
        if not isinstance(value, int) or value < 0:
            return False, f"trusted export has invalid {field}"
    return True, "trusted export verified"


def read_key_file(path: str | Path) -> bytes:
    key = Path(path).read_bytes()
    if not key:
        raise ValueError("trusted export key file must not be empty")
    return key
