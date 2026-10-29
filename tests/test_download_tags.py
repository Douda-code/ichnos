from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

from ichnos.collectors.download_tags import parse_zone_identifier, read_download_tags
from ichnos.ingest import ingest_download_tags
from ichnos.store.sqlite_store import SQLiteStore


_SAMPLE_LINES = (
    "[ZoneTransfer]\r\nZoneId=3\r\n"
    "ReferrerUrl=https://www.python.org/downloads/release/x/\r\n"
    "HostUrl=https://www.python.org/ftp/python/3.12.15/f.tar.xz"
)
_SAMPLE_SPACES = (
    "[ZoneTransfer]  ZoneId=3  "
    "ReferrerUrl=https://www.python.org/downloads/release/x/  "
    "HostUrl=https://www.python.org/ftp/python/3.12.15/f.tar.xz"
)


def test_zone_identifier_parser_handles_newlines_and_spaces() -> None:
    assert parse_zone_identifier(_SAMPLE_LINES) == parse_zone_identifier(_SAMPLE_SPACES)
    assert parse_zone_identifier(_SAMPLE_LINES) == {
        "zone_id": "3",
        "referrer_url": "https://www.python.org/downloads/release/x/",
        "host_url": "https://www.python.org/ftp/python/3.12.15/f.tar.xz",
    }


def test_zone_identifier_parser_strips_url_secrets_and_requires_section() -> None:
    parsed = parse_zone_identifier(
        "[ZoneTransfer] ZoneId=3 HostUrl=https://host.test/file?sig=SECRET#fragment"
    )
    assert parsed["host_url"] == "https://host.test/file"
    assert parsed["url_query_stripped"] == "true"
    assert "SECRET" not in repr(parsed)
    assert parse_zone_identifier("ZoneId=3 HostUrl=https://host.test/") == {}


def test_zone_identifier_parser_bounds_odd_input() -> None:
    assert parse_zone_identifier("x" * 10_000) == {}


_WINDOWS_ONLY = pytest.mark.skipif(
    not sys.platform.startswith("win"), reason="Zone.Identifier ADS requires Windows"
)


def _write_tag(path: Path, text: str = _SAMPLE_LINES) -> None:
    with open(str(path) + ":Zone.Identifier", "w", encoding="utf-8", newline="") as stream:
        stream.write(text)


@_WINDOWS_ONLY
def test_reader_scans_top_level_supported_files_and_optional_hash(tmp_path: Path) -> None:
    tagged = tmp_path / "installer.EXE"
    tagged.write_bytes(b"installer bytes")
    _write_tag(tagged)
    untagged = tmp_path / "plain.exe"
    untagged.write_bytes(b"plain")
    text_file = tmp_path / "notes.txt"
    text_file.write_bytes(b"text")
    _write_tag(text_file)
    nested = tmp_path / "nested"
    nested.mkdir()
    nested_file = nested / "nested.exe"
    nested_file.write_bytes(b"nested")
    _write_tag(nested_file)

    result = read_download_tags(str(tmp_path))
    assert result.scanned == 2
    assert result.tagged == 1
    assert result.skipped_by_extension == 1
    assert len(result.events) == 1
    event = result.events[0]
    assert event.category == "download_tag"
    assert event.source == "zone_identifier"
    assert event.source_event_id == 0
    assert event.details["target_file"] == str(tagged)
    assert event.details["file_name"] == "installer.EXE"
    assert event.details["zone_id"] == "3"
    assert event.details["host_url"].endswith("f.tar.xz")
    assert event.file_hash is None
    assert event.raw == _SAMPLE_LINES

    hashed = read_download_tags(str(tmp_path), hash_files=True)
    hash_event = next(event for event in hashed.events if event.details["file_name"] == "installer.EXE")
    assert hash_event.file_hash == hashlib.sha256(b"installer bytes").hexdigest()


@_WINDOWS_ONLY
def test_reader_event_ids_are_deterministic_and_max_files_is_reported(tmp_path: Path) -> None:
    first = tmp_path / "first.exe"
    first.write_bytes(b"first")
    _write_tag(first)
    second = tmp_path / "second.exe"
    second.write_bytes(b"second")
    _write_tag(second)

    first_scan = read_download_tags(str(tmp_path))
    second_scan = read_download_tags(str(tmp_path))
    assert [event.event_id for event in first_scan.events] == [event.event_id for event in second_scan.events]

    capped = read_download_tags(str(tmp_path), max_files=1)
    assert capped.scanned == 1
    assert capped.tagged == 1
    assert "max_files reached" in capped.errors


def test_ingest_download_tags_stores_events_and_returns_counts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ichnos.collectors.download_tags import DownloadTagResult
    from ichnos.schema.event import Event
    from datetime import datetime, timezone

    event = Event(
        event_id="zonetag:host:id:time",
        timestamp=datetime(2026, 10, 29, tzinfo=timezone.utc),
        host="host",
        source="zone_identifier",
        source_event_id=0,
        category="download_tag",
    )
    monkeypatch.setattr(
        "ichnos.ingest.read_download_tags",
        lambda root, **kwargs: DownloadTagResult([event], 4, 1, 2, ["max_files reached"]),
    )
    store = SQLiteStore()
    report = ingest_download_tags(store, str(tmp_path))

    assert report.inserted == 1
    assert report.scanned == 4
    assert report.tagged == 1
    assert report.skipped_by_extension == 2
    assert report.errors == ["max_files reached"]
    assert store.get(event.event_id) == event
