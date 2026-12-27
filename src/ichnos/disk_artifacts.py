from __future__ import annotations

import os
import stat
import struct
from pathlib import Path

from ichnos.sanitize import clean_text

MAX_PREFETCH_BYTES = 128 * 1024 * 1024
_PREFETCH_VERSIONS = frozenset({17, 23, 26, 30, 31})


def parse_prefetch_header(path: str | Path) -> dict[str, object]:
    """Validate a raw, uncompressed Windows Prefetch header; body parsing is unsupported."""
    artifact = Path(path)
    info = artifact.lstat()
    if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400):
        raise ValueError("Prefetch artifact must not be a link or reparse point")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Prefetch artifact must be a regular file")
    if info.st_size < 84 or info.st_size > MAX_PREFETCH_BYTES:
        raise ValueError("Prefetch artifact size is outside the supported header bounds")
    with artifact.open("rb") as stream:
        header = stream.read(84)
    if len(header) != 84 or header[4:8] != b"SCCA":
        raise ValueError("Prefetch signature is missing or truncated")
    version = struct.unpack_from("<I", header, 0)[0]
    declared_size = struct.unpack_from("<I", header, 12)[0]
    if version not in _PREFETCH_VERSIONS:
        raise ValueError("unsupported Prefetch header version")
    if declared_size < 84 or declared_size != info.st_size:
        raise ValueError("Prefetch declared size does not match the copied file")
    name_bytes = header[16:76]
    try:
        executable_name = clean_text(
            name_bytes.decode("utf-16-le").split("\x00", 1)[0],
            max_len=260,
        )
    except UnicodeDecodeError as exc:
        raise ValueError("Prefetch executable-name field is malformed") from exc
    if not executable_name or "\x00" in executable_name:
        raise ValueError("Prefetch executable-name field is empty")
    return {
        "format": "windows-prefetch-header",
        "format_version": version,
        "declared_size_bytes": declared_size,
        "physical_size_bytes": info.st_size,
        "executable_name": executable_name,
        "body_parsed": False,
    }
