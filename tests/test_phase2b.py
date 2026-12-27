from __future__ import annotations

import hashlib
import json
import sqlite3
import shutil
import struct
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ichnos.chromium_history import parse_chromium_history
from ichnos.config import Settings
from ichnos.coverage import coverage_for_window
from ichnos.disk_artifacts import parse_prefetch_header
from ichnos.file_metadata import extract_file_metadata
from ichnos.findings.engine import run_investigation
from ichnos.findings.models import Anchor
from ichnos.findings.scenarios import ScenarioAnswerKey, ScenarioQuestion, score_investigation
from ichnos.offline_bundle import create_bundle, verify_bundle
from ichnos.offline_ingest import parse_offline_bundle
from ichnos.query.api import Query
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.tools.runner import call_tool
from ichnos.cli import main

BASE = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
_CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _create_history(path: Path, *, malformed_start: object | None = None) -> None:
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE downloads (
            id INTEGER PRIMARY KEY, start_time INTEGER, target_path TEXT, current_path TEXT,
            state INTEGER, received_bytes INTEGER, total_bytes INTEGER
        );
        CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
        """
    )
    chrome_time = int((BASE - _CHROME_EPOCH).total_seconds()) * 1_000_000
    connection.execute(
        "INSERT INTO downloads VALUES (1, ?, ?, ?, 0, 42, 42)",
        (
            malformed_start if malformed_start is not None else chrome_time,
            r"C:\Users\alice\Downloads\sample.exe",
            r"C:\Users\alice\Downloads\sample.exe",
        ),
    )
    connection.executemany(
        "INSERT INTO downloads_url_chains VALUES (1, ?, ?)",
        [
            (0, "https://alice:secret@example.test/download?token=private#fragment"),
            (1, "https://cdn.example.test/sample.exe?session=secret"),
        ],
    )
    connection.execute("INSERT INTO urls VALUES (7, 'https://visited.example.test/?secret=1', 'Private title')")
    connection.execute("INSERT INTO visits VALUES (1, 7, ?)", (chrome_time,))
    connection.commit()
    connection.close()


def _bundle(tmp_path: Path, *, history: bool = True) -> Path:
    source = tmp_path / "copied"
    source.mkdir()
    if history:
        target = source / "artifacts" / "browser" / "chromium" / "Default" / "History"
        target.parent.mkdir(parents=True)
        _create_history(target)
    bundle = tmp_path / "bundle"
    create_bundle(
        source,
        bundle,
        source_host="LAB-HOST",
        collected_at=BASE,
        parser_versions={"chromium_history": "1"},
    )
    return bundle


def test_offline_bundle_round_trip_and_chromium_privacy(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    verified = verify_bundle(bundle)
    assert verified.ok, verified.errors
    parsed = parse_offline_bundle(bundle)
    assert parsed.source_host == "LAB-HOST"
    assert parsed.artifacts_parsed == 1
    assert len(parsed.events) == 1

    event = parsed.events[0]
    assert event.source == "chromium_history"
    assert event.category == "browser_download"
    assert event.timestamp == BASE
    assert event.details["file_name"] == "sample.exe"
    assert event.details["url_chain"] == [
        "https://example.test/download",
        "https://cdn.example.test/sample.exe",
    ]
    rendered = json.dumps(event.details)
    assert "alice" not in rendered
    assert "secret" not in rendered
    assert "Private title" not in rendered
    assert "visited.example.test" not in rendered
    assert event.raw == ""


@pytest.mark.parametrize("include_shm", [False, True])
def test_offline_import_uses_temporary_copies_of_wal_sidecars(
    tmp_path: Path,
    include_shm: bool,
) -> None:
    original = tmp_path / "History"
    _create_history(original)
    writer = sqlite3.connect(original)
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("PRAGMA wal_autocheckpoint=0")
    writer.execute("UPDATE downloads SET state=1 WHERE id=1")
    writer.commit()
    wal = Path(str(original) + "-wal")
    shm = Path(str(original) + "-shm")
    assert wal.is_file()

    source = tmp_path / "copied"
    target = source / "artifacts" / "browser" / "chromium" / "Default" / "History"
    target.parent.mkdir(parents=True)
    shutil.copyfile(original, target)
    shutil.copyfile(wal, Path(str(target) + "-wal"))
    if include_shm and shm.is_file():
        shutil.copyfile(shm, Path(str(target) + "-shm"))
    bundle = tmp_path / "bundle"
    create_bundle(source, bundle, source_host="LAB-HOST", collected_at=BASE)
    source_hash = hashlib.sha256(target.read_bytes()).hexdigest()

    imported = parse_offline_bundle(bundle)
    writer.close()

    assert len(imported.events) == 1
    assert imported.events[0].details["state"] == 1
    assert hashlib.sha256(target.read_bytes()).hexdigest() == source_hash
    assert verify_bundle(bundle).ok


def test_offline_bundle_detects_missing_corrupt_and_unlisted_files(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    artifact = bundle / "artifacts" / "browser" / "chromium" / "Default" / "History"
    artifact.write_bytes(artifact.read_bytes() + b"corrupt")
    result = verify_bundle(bundle)
    assert not result.ok
    assert any("mismatch" in error for error in result.errors)

    artifact.unlink()
    result = verify_bundle(bundle)
    assert not result.ok
    assert any("missing" in error for error in result.errors)

    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_bytes(b"replacement")
    extra = bundle / "unlisted.bin"
    extra.write_bytes(b"extra")
    result = verify_bundle(bundle)
    assert not result.ok
    assert any("unlisted" in error for error in result.errors)


def test_offline_bundle_detects_manifest_tampering(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path, history=False)
    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["source_host"] = "replaced-host"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    result = verify_bundle(bundle)
    assert not result.ok
    assert "manifest checksum mismatch" in result.errors[0]


def test_bundle_creation_never_overwrites_destination_or_source(tmp_path: Path) -> None:
    source = tmp_path / "evidence"
    source.mkdir()
    original = source / "copy.evtx"
    original.write_bytes(b"evidence bytes")
    source_hash = hashlib.sha256(original.read_bytes()).hexdigest()
    bundle = tmp_path / "bundle"
    create_bundle(source, bundle, source_host="host")
    with pytest.raises(ValueError, match="already exists"):
        create_bundle(source, bundle, source_host="host")
    assert hashlib.sha256(original.read_bytes()).hexdigest() == source_hash


def test_chromium_parser_skips_malformed_rows_and_rejects_schema_drift(tmp_path: Path) -> None:
    malformed = tmp_path / "malformed.db"
    _create_history(malformed, malformed_start="not-a-time")
    result = parse_chromium_history(
        malformed,
        artifact_path="browser/chromium/History",
        artifact_sha256="a" * 64,
        source_host="host",
        bundle_id="bundle",
    )
    assert result.events == ()
    assert result.skipped_rows == 1

    drifted = tmp_path / "drifted.db"
    connection = sqlite3.connect(drifted)
    connection.execute("CREATE TABLE downloads (id INTEGER PRIMARY KEY, start_time_us INTEGER)")
    connection.commit()
    connection.close()
    with pytest.raises(ValueError, match="schema"):
        parse_chromium_history(
            drifted,
            artifact_path="browser/chromium/History",
            artifact_sha256="a" * 64,
            source_host="host",
            bundle_id="bundle",
        )


def test_chromium_parser_fails_closed_on_corruption_and_inconsistent_wal(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"not sqlite")
    with pytest.raises(ValueError, match="corrupt|read-only"):
        parse_chromium_history(
            corrupt,
            artifact_path="browser/chromium/History",
            artifact_sha256="a" * 64,
            source_host="host",
            bundle_id="bundle",
        )

    history = tmp_path / "History"
    _create_history(history)
    Path(str(history) + "-wal").write_bytes(b"uncommitted WAL")
    with pytest.raises(ValueError, match="WAL"):
        parse_chromium_history(
            history,
            artifact_path="browser/chromium/History",
            artifact_sha256="a" * 64,
            source_host="host",
            bundle_id="bundle",
        )


def test_chromium_parser_rejects_incomplete_url_chain(tmp_path: Path) -> None:
    history = tmp_path / "History"
    _create_history(history)
    connection = sqlite3.connect(history)
    connection.execute("DELETE FROM downloads_url_chains WHERE chain_index = 0")
    connection.commit()
    connection.close()
    with pytest.raises(ValueError, match="incomplete URL chain"):
        parse_chromium_history(
            history,
            artifact_path="browser/chromium/History",
            artifact_sha256="a" * 64,
            source_host="host",
            bundle_id="bundle",
        )


def test_offline_cli_imports_history_and_scores_historical_scenario(tmp_path: Path, capsys) -> None:
    bundle = _bundle(tmp_path)
    database = tmp_path / "evidence.sqlite"
    assert main(["collect-offline", str(bundle), "--db", str(database)]) == 0
    assert "events=1" in capsys.readouterr().out

    with SQLiteStore(str(database)) as store:
        events = store.events_for_source("chromium_history")
        assert len(events) == 1
        assert store.collection_runs("chromium_history")[0]["status"] == "success"
        coverage = coverage_for_window(Query(store), BASE.replace(hour=11), BASE.replace(hour=13))
        assert "chromium_history" in {source.source for source in coverage.sources}
        result = run_investigation(
            Query(store),
            Anchor("window", None, BASE.replace(hour=11), BASE.replace(hour=13)),
        )
    key = ScenarioAnswerKey(
        scenario_id="scenario-5-chromium-history",
        title="Copied Chromium download history",
        expected_outcome="insufficient_evidence",
        questions=(
            ScenarioQuestion(
                "Q1",
                "A",
                "What download did copied browser history record?",
                "partly",
                required_rule_ids=("browser_history_downloads",),
                required_evidence_ids=(events[0].event_id,),
                required_claim_terms=("sample.exe",),
                required_partial_terms=("does not prove successful completion or execution",),
            ),
        ),
    )
    score = score_investigation(result, key)
    assert score.passed, score


def test_prefetch_header_parser_discloses_header_only_support(tmp_path: Path) -> None:
    path = tmp_path / "SAMPLE.EXE-12345678.pf"
    header = bytearray(84)
    struct.pack_into("<I", header, 0, 30)
    header[4:8] = b"SCCA"
    struct.pack_into("<I", header, 12, len(header))
    header[16:76] = "sample.exe".encode("utf-16-le").ljust(60, b"\x00")
    path.write_bytes(header)
    parsed = parse_prefetch_header(path)
    assert parsed == {
        "format": "windows-prefetch-header",
        "format_version": 30,
        "declared_size_bytes": 84,
        "physical_size_bytes": 84,
        "executable_name": "sample.exe",
        "body_parsed": False,
    }

    struct.pack_into("<I", header, 12, 85)
    path.write_bytes(header)
    with pytest.raises(ValueError, match="size"):
        parse_prefetch_header(path)


def _make_pe() -> bytes:
    data = bytearray(0x80 + 24 + 96)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 3, 1_700_000_000, 0, 0, 96, 0x010F)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<I", data, optional + 56, 0x5000)
    struct.pack_into("<H", data, optional + 68, 3)
    return bytes(data)


def test_file_metadata_extracts_pe_and_redacts_document_authors(tmp_path: Path) -> None:
    pe = tmp_path / "sample.exe"
    pe.write_bytes(_make_pe())
    result = extract_file_metadata(str(pe), now=lambda: BASE)
    assert result["metadata"] == {
        "format": "pe",
        "machine": 0x14C,
        "section_count": 3,
        "timestamp_utc": "2023-11-14T22:13:20Z",
        "optional_header": "PE32",
        "entry_point_rva": 0x1000,
        "image_size_bytes": 0x5000,
        "subsystem": 3,
    }

    document = tmp_path / "sample.docx"
    with zipfile.ZipFile(document, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(
            "docProps/core.xml",
            '<coreProperties xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<dc:creator>Private Author</dc:creator></coreProperties>",
        )
        archive.writestr(
            "docProps/app.xml",
            '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
            "<Pages>12</Pages><Words>34</Words></Properties>",
        )
    doc_result = extract_file_metadata(str(document), now=lambda: BASE)
    document_metadata = json.dumps(doc_result["metadata"])
    assert "Private Author" not in document_metadata
    assert doc_result["metadata"]["creator_present"] is True
    assert doc_result["metadata"]["page_count"] == 12


def test_file_metadata_tool_is_named_level2_and_audited(tmp_path: Path) -> None:
    pe = tmp_path / "named.exe"
    pe.write_bytes(_make_pe())
    settings = Settings(data_dir=tmp_path / "data", downloads_root=None, granted_level=2)
    with SQLiteStore() as store:
        result = call_tool(store, settings, "file_metadata", {"path": str(pe)})
        audit = store.audit_list(10)
        stored = store.events_for_source("targeted_analysis")
    assert result.ok
    assert audit[0]["tool"] == "file_metadata"
    assert audit[0]["ok"] is True
    assert stored[0].details["tool_name"] == "file_metadata"
    assert stored[0].details["metadata"]["format"] == "pe"
    with SQLiteStore() as findings_store:
        findings_store.add_many(stored)
        anchor = Anchor(
            "window",
            None,
            stored[0].timestamp.replace(microsecond=0),
            stored[0].timestamp.replace(microsecond=0).replace(second=59),
        )
        investigation = run_investigation(Query(findings_store), anchor)
    assert any(
        "pe metadata inspection" in finding.claim.casefold()
        for finding in investigation.findings
    )


def test_file_metadata_rejects_malformed_pe_and_unsupported_documents(tmp_path: Path) -> None:
    malformed = tmp_path / "malformed.exe"
    malformed.write_bytes(b"MZ" + b"\x00" * 80)
    with pytest.raises(ValueError, match="PE signature"):
        extract_file_metadata(str(malformed), now=lambda: BASE)
    unsupported = tmp_path / "notes.txt"
    unsupported.write_text("not a supported artifact", encoding="utf-8")
    with pytest.raises(ValueError, match="supported file metadata"):
        extract_file_metadata(str(unsupported), now=lambda: BASE)
