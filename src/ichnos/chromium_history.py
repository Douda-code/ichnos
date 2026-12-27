from __future__ import annotations

import hashlib
import sqlite3
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import PureWindowsPath
from pathlib import Path
from urllib.parse import quote, urlsplit

from ichnos.sanitize import clean_text, strip_url_secrets
from ichnos.schema.event import Event

PARSER_NAME = "ichnos-chromium-history"
PARSER_VERSION = "1"
MAX_DOWNLOADS = 20_000
MAX_CHAIN_ROWS = 100_000
MAX_URLS_PER_DOWNLOAD = 20
_CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class ChromiumHistoryResult:
    events: tuple[Event, ...]
    skipped_rows: int
    truncated: bool


def _safe_sidecar(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ValueError("cannot inspect Chromium database sidecar") from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or bool(getattr(info, "st_file_attributes", 0) & 0x400)
        or not stat.S_ISREG(info.st_mode)
    ):
        raise ValueError("Chromium database sidecars must be regular files")
    if path.name.endswith("-wal") and info.st_size:
        with path.open("rb") as stream:
            magic = stream.read(4)
        if magic not in {b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"}:
            raise ValueError("Chromium database WAL sidecar has an invalid header")


def _as_utc(value: object) -> datetime | None:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        return None
    try:
        return _CHROME_EPOCH + timedelta(microseconds=value)
    except OverflowError:
        return None


def _safe_url(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 8192:
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme.casefold() not in {"http", "https"} or not parts.hostname:
            return None
    except ValueError:
        return None
    cleaned, _ = strip_url_secrets(value)
    return clean_text(cleaned, max_len=2048)


def _file_name(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    name = PureWindowsPath(value).name
    return clean_text(name, max_len=260) if name else None


def _column_names(connection: sqlite3.Connection, table: str) -> set[str]:
    return {
        str(row[1])
        for row in connection.execute(f'PRAGMA table_info("{table}")').fetchall()
    }


def parse_chromium_history(
    database_path: str | Path,
    *,
    artifact_path: str,
    artifact_sha256: str,
    source_host: str,
    bundle_id: str,
    max_downloads: int = MAX_DOWNLOADS,
) -> ChromiumHistoryResult:
    """Read Chromium download rows from a copied database; never inspect visit URLs."""
    if not 1 <= max_downloads <= MAX_DOWNLOADS:
        raise ValueError(f"max_downloads must be between 1 and {MAX_DOWNLOADS}")
    if len(artifact_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in artifact_sha256):
        raise ValueError("artifact_sha256 must be a lowercase SHA-256 digest")
    path = Path(database_path)
    info = path.lstat()
    if (
        stat.S_ISLNK(info.st_mode)
        or bool(getattr(info, "st_file_attributes", 0) & 0x400)
        or not stat.S_ISREG(info.st_mode)
    ):
        raise ValueError("Chromium history must be a regular copied database file")
    if info.st_size > 512 * 1024 * 1024:
        raise ValueError("Chromium history database exceeds 512 MB")
    _safe_sidecar(Path(str(path) + "-wal"))
    _safe_sidecar(Path(str(path) + "-shm"))
    _safe_sidecar(Path(str(path) + "-journal"))
    uri = "file:" + quote(path.resolve().as_posix(), safe="/:") + "?mode=ro"

    try:
        connection = sqlite3.connect(uri, uri=True, timeout=0.5)
    except sqlite3.Error as exc:
        raise ValueError("Chromium history database cannot be opened read-only") from exc
    try:
        connection.execute("PRAGMA query_only=ON")
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise ValueError("Chromium history database integrity check failed")
        tables = {
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "downloads" not in tables:
            raise ValueError("unsupported Chromium history schema: downloads table missing")
        download_columns = _column_names(connection, "downloads")
        if not {"id", "start_time"}.issubset(download_columns):
            raise ValueError("unsupported Chromium history schema: required download columns missing")

        selected_fields = (
            "id", "start_time", "target_path", "current_path", "state",
            "received_bytes", "total_bytes",
        )
        selected_sql = ", ".join(
            f'"{field}"' if field in download_columns else f'NULL AS "{field}"'
            for field in selected_fields
        )
        rows = connection.execute(
            f"SELECT {selected_sql} FROM downloads ORDER BY id LIMIT ?",
            (max_downloads + 1,),
        ).fetchall()
        truncated = len(rows) > max_downloads
        rows = rows[:max_downloads]

        chains: dict[int, list[tuple[int, str]]] = {}
        if "downloads_url_chains" in tables and rows:
            chain_columns = _column_names(connection, "downloads_url_chains")
            if not {"id", "chain_index", "url"}.issubset(chain_columns):
                raise ValueError("unsupported Chromium history schema: URL-chain columns missing")
            all_chains = connection.execute(
                "SELECT id, chain_index, url FROM downloads_url_chains "
                "ORDER BY id, chain_index LIMIT ?",
                (MAX_CHAIN_ROWS + 1,),
            ).fetchall()
            if len(all_chains) > MAX_CHAIN_ROWS:
                raise ValueError("Chromium history URL-chain count exceeds the parser limit")
            download_ids = {row[0] for row in rows if isinstance(row[0], int)}
            for download_id, chain_index, url in all_chains:
                if download_id not in download_ids:
                    continue
                if (
                    not isinstance(chain_index, int)
                    or isinstance(chain_index, bool)
                    or chain_index < 0
                ):
                    raise ValueError("Chromium history contains an invalid URL-chain index")
                chain = chains.setdefault(download_id, [])
                if len(chain) >= MAX_URLS_PER_DOWNLOAD:
                    raise ValueError("Chromium history URL chain exceeds the per-download limit")
                if any(index == chain_index for index, _ in chain):
                    raise ValueError("Chromium history contains a duplicate URL-chain index")
                chain.append((chain_index, str(url) if url is not None else ""))
            if any(
                sorted(index for index, _ in chain) != list(range(len(chain)))
                for chain in chains.values()
            ):
                raise ValueError("Chromium history contains an incomplete URL chain")
    except sqlite3.Error as exc:
        raise ValueError("Chromium history database is corrupt or uses an unsupported schema") from exc
    finally:
        connection.close()

    events: list[Event] = []
    skipped = 0
    for row in rows:
        download_id, start_time, target_path, current_path, state, received, total = row
        timestamp = _as_utc(start_time)
        if (
            not isinstance(download_id, int)
            or isinstance(download_id, bool)
            or download_id < 0
            or timestamp is None
        ):
            skipped += 1
            continue
        urls: list[str] = []
        for _, raw_url in sorted(chains.get(download_id, [])):
            url = _safe_url(raw_url)
            if url is not None:
                urls.append(url)
        details: dict[str, object] = {
            "artifact_path": clean_text(artifact_path, max_len=500),
            "artifact_sha256": artifact_sha256,
            "parser_name": PARSER_NAME,
            "parser_version": PARSER_VERSION,
            "bundle_id": clean_text(bundle_id, max_len=64),
            "download_id": download_id,
            "file_name": _file_name(target_path) or _file_name(current_path),
            "url_chain": urls,
        }
        if isinstance(state, int) and not isinstance(state, bool):
            details["state"] = state
        for field, value in (("received_bytes", received), ("total_bytes", total)):
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                details[field] = value
        event_key = hashlib.sha256(
            f"{bundle_id}\x00{artifact_sha256}\x00{download_id}".encode("utf-8")
        ).hexdigest()
        events.append(Event(
            event_id=f"offline:chromium:{event_key}",
            timestamp=timestamp,
            host=clean_text(source_host, max_len=255) or "unknown",
            source="chromium_history",
            source_event_id=download_id,
            category="browser_download",
            file_hash=None,
            details=details,
            raw="",
        ))
    return ChromiumHistoryResult(tuple(events), skipped, truncated)
