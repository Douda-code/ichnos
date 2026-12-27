from __future__ import annotations

import hashlib
import io
import os
import stat
import struct
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree
from collections.abc import Callable

from ichnos.sanitize import clean_text

TOOL_VERSION = "1"
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 2_000
MAX_ARCHIVE_CONTENT_BYTES = 50 * 1024 * 1024
MAX_PROPERTY_XML_BYTES = 1_000_000
_HASH_CHUNK_BYTES = 1024 * 1024
_OOXML_EXTENSIONS = {".docx", ".xlsx", ".pptx"}
_CORE_NAMESPACE = "{http://purl.org/dc/elements/1.1/}"
_DCTERMS_NAMESPACE = "{http://purl.org/dc/terms/}"
_APP_NAMESPACE = "{http://schemas.openxmlformats.org/officeDocument/2006/extended-properties}"


def _read_named_file(path: str) -> tuple[Path, os.stat_result, bytes, str]:
    if not path.strip() or "\x00" in path:
        raise ValueError("path must be a non-empty file path")
    target = Path(path).expanduser().absolute()
    info = target.lstat()
    if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400):
        raise ValueError("path must not be a symlink or reparse point")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("path must be a regular file")
    if info.st_size > MAX_FILE_BYTES:
        raise ValueError(f"path exceeds maximum size of {MAX_FILE_BYTES} bytes")
    digest = hashlib.sha256()
    chunks: list[bytes] = []
    total = 0
    with target.open("rb") as stream:
        for chunk in iter(lambda: stream.read(_HASH_CHUNK_BYTES), b""):
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise ValueError(f"path exceeds maximum size of {MAX_FILE_BYTES} bytes")
            digest.update(chunk)
            chunks.append(chunk)
    after = target.stat()
    if total != info.st_size or info.st_size != after.st_size or info.st_mtime_ns != after.st_mtime_ns:
        raise ValueError("file changed while metadata was being read")
    return target, info, b"".join(chunks), digest.hexdigest()


def _parse_pe(data: bytes) -> dict[str, object]:
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("file is not a supported PE image")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset < 64 or pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("PE signature or COFF header is malformed")
    machine, section_count, timestamp, _, _, optional_size, _ = struct.unpack_from(
        "<HHIIIHH", data, pe_offset + 4
    )
    optional_start = pe_offset + 24
    optional_end = optional_start + optional_size
    if section_count > 96 or optional_size < 70 or optional_end > len(data):
        raise ValueError("PE headers exceed supported bounds")
    magic = struct.unpack_from("<H", data, optional_start)[0]
    if magic not in {0x10B, 0x20B}:
        raise ValueError("unsupported PE optional-header format")
    entry_point = struct.unpack_from("<I", data, optional_start + 16)[0]
    image_size = struct.unpack_from("<I", data, optional_start + 56)[0]
    subsystem = struct.unpack_from("<H", data, optional_start + 68)[0]
    return {
        "format": "pe",
        "machine": machine,
        "section_count": section_count,
        "timestamp_utc": (
            datetime.fromtimestamp(timestamp, timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
            if timestamp
            else None
        ),
        "optional_header": "PE32+" if magic == 0x20B else "PE32",
        "entry_point_rva": entry_point,
        "image_size_bytes": image_size,
        "subsystem": subsystem,
    }


def _safe_document_time(value: str) -> str | None:
    if not value or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        return None
    return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_ooxml(path: Path, data: bytes) -> dict[str, object]:
    source = io.BytesIO(data)
    if not zipfile.is_zipfile(source):
        raise ValueError("Office document is not a valid ZIP-based OOXML file")
    try:
        source.seek(0)
        with zipfile.ZipFile(source) as archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_ENTRIES:
                raise ValueError("Office document contains too many archive entries")
            if len({item.filename for item in members}) != len(members):
                raise ValueError("Office document contains duplicate archive paths")
            if sum(item.file_size for item in members) > MAX_ARCHIVE_CONTENT_BYTES:
                raise ValueError("Office document expands beyond the metadata size limit")
            names = {item.filename for item in members}
            if "[Content_Types].xml" not in names:
                raise ValueError("Office document is missing OOXML content types")

            def read_property(name: str) -> bytes:
                if name not in names:
                    return b""
                if archive.getinfo(name).file_size > MAX_PROPERTY_XML_BYTES:
                    raise ValueError("Office properties exceed the metadata size limit")
                with archive.open(name) as stream:
                    value = stream.read(MAX_PROPERTY_XML_BYTES + 1)
                if len(value) > MAX_PROPERTY_XML_BYTES:
                    raise ValueError("Office properties exceed the metadata size limit")
                return value

            core = read_property("docProps/core.xml")
            app = read_property("docProps/app.xml")
    except (OSError, zipfile.BadZipFile, KeyError, RuntimeError, EOFError) as exc:
        raise ValueError("Office document archive is malformed") from exc
    if len(core) > MAX_PROPERTY_XML_BYTES or len(app) > MAX_PROPERTY_XML_BYTES:
        raise ValueError("Office properties exceed the metadata size limit")
    try:
        core_root = ElementTree.fromstring(core) if core else None
        app_root = ElementTree.fromstring(app) if app else None
    except ElementTree.ParseError as exc:
        raise ValueError("Office document properties are malformed") from exc

    core_fields = {
        child.tag: (child.text or "").strip()
        for child in (list(core_root) if core_root is not None else [])
    }
    app_fields = {
        child.tag: (child.text or "").strip()
        for child in (list(app_root) if app_root is not None else [])
    }
    metadata: dict[str, object] = {
        "format": path.suffix.casefold().lstrip("."),
        "archive_entries": len(members),
        "creator_present": bool(core_fields.get(_CORE_NAMESPACE + "creator")),
        "last_modified_by_present": bool(core_fields.get(_CORE_NAMESPACE + "lastModifiedBy")),
        "created_utc": _safe_document_time(core_fields.get(_DCTERMS_NAMESPACE + "created", "")),
        "modified_utc": _safe_document_time(core_fields.get(_DCTERMS_NAMESPACE + "modified", "")),
    }
    for property_name, result_key in (
        ("Words", "word_count"),
        ("Pages", "page_count"),
        ("Slides", "slide_count"),
        ("Characters", "character_count"),
    ):
        raw_value = app_fields.get(_APP_NAMESPACE + property_name)
        if raw_value and raw_value.isdecimal():
            metadata[result_key] = min(int(raw_value), 2**31 - 1)
    return metadata


def extract_file_metadata(
    path: str,
    *,
    now: Callable[[], datetime] | None = None,
) -> dict[str, object]:
    """Extract bounded PE or OOXML metadata from one named file, without network access."""
    target, info, content, digest = _read_named_file(path)
    if content[:2] == b"MZ":
        metadata = _parse_pe(content)
    elif target.suffix.casefold() in _OOXML_EXTENSIONS:
        metadata = _parse_ooxml(target, content)
    else:
        raise ValueError("supported file metadata formats are PE and OOXML (.docx, .xlsx, .pptx)")
    clock = now or (lambda: datetime.now(timezone.utc))
    analyzed_at = clock()
    if analyzed_at.tzinfo is None or analyzed_at.utcoffset() != timezone.utc.utcoffset(analyzed_at):
        raise ValueError("analysis timestamp must be timezone-aware UTC")
    return {
        "tool": "file_metadata",
        "tool_version": TOOL_VERSION,
        "analyzed_at_utc": analyzed_at.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "target_file": clean_text(str(target), max_len=500),
        "file_name": clean_text(target.name, max_len=260),
        "size_bytes": int(info.st_size),
        "input_hash": digest,
        "metadata": metadata,
    }
