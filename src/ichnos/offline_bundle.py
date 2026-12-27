from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import stat
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Mapping

from ichnos.sanitize import clean_text

BUNDLE_FORMAT = "ichnos-offline-bundle/v1"
MANIFEST_NAME = "manifest.json"
MANIFEST_HASH_NAME = "manifest.sha256"
MAX_FILES = 10_000
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
_CHUNK_BYTES = 1024 * 1024


class BundleError(ValueError):
    """Raised when an offline bundle is invalid or unsafe to read."""


@dataclass(frozen=True)
class BundleVerification:
    ok: bool
    root: Path
    manifest: dict[str, object] | None
    errors: tuple[str, ...]


def _is_reparse_or_link(file_stat: os.stat_result) -> bool:
    return stat.S_ISLNK(file_stat.st_mode) or bool(getattr(file_stat, "st_file_attributes", 0) & 0x400)


def _utc_text(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() != timezone.utc.utcoffset(value):
        raise ValueError("timestamps must be timezone-aware UTC")
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _valid_utc_text(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() == timezone.utc.utcoffset(parsed)


def _relative_name(value: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise BundleError("bundle contains an invalid artifact path")
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
        raise BundleError("bundle contains an unsafe artifact path")
    if ":" in value or value in {MANIFEST_NAME, MANIFEST_HASH_NAME}:
        raise BundleError("bundle contains a reserved artifact path")
    return relative


def _source_files(source: Path) -> list[tuple[Path, str]]:
    root_stat = source.lstat()
    if _is_reparse_or_link(root_stat) or not stat.S_ISDIR(root_stat.st_mode):
        raise BundleError("source must be a regular directory, not a link or reparse point")
    files: list[tuple[Path, str]] = []
    for current, directories, names in os.walk(source, followlinks=False):
        current_path = Path(current)
        for directory in list(directories):
            candidate = current_path / directory
            if _is_reparse_or_link(candidate.lstat()):
                raise BundleError(f"source contains a linked directory: {candidate.relative_to(source)}")
        for name in names:
            candidate = current_path / name
            metadata = candidate.lstat()
            if _is_reparse_or_link(metadata) or not stat.S_ISREG(metadata.st_mode):
                raise BundleError(f"source contains a non-regular file: {candidate.relative_to(source)}")
            relative = candidate.relative_to(source).as_posix()
            _relative_name(relative)
            if metadata.st_size > MAX_FILE_BYTES:
                raise BundleError(f"source file exceeds {MAX_FILE_BYTES} bytes: {relative}")
            files.append((candidate, relative))
            if len(files) > MAX_FILES:
                raise BundleError(f"source exceeds the {MAX_FILES}-file bundle limit")
    files.sort(key=lambda item: item[1])
    return files


def _copy_and_hash(source: Path, destination: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    total = 0
    with source.open("rb") as reader, destination.open("xb") as writer:
        for chunk in iter(lambda: reader.read(_CHUNK_BYTES), b""):
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise BundleError(f"source file grew beyond {MAX_FILE_BYTES} bytes while copying")
            digest.update(chunk)
            writer.write(chunk)
    return total, digest.hexdigest()


def create_bundle(
    source_dir: str | Path,
    bundle_dir: str | Path,
    *,
    source_host: str,
    collected_at: datetime | None = None,
    parser_versions: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Copy evidence into a new checksummed bundle without modifying its source."""
    source = Path(source_dir).expanduser().absolute()
    destination = Path(bundle_dir).expanduser().absolute()
    if not isinstance(source_host, str) or not source_host.strip():
        raise ValueError("source_host must not be empty")
    versions = dict(parser_versions or {})
    if any(
        not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip()
        for name, version in versions.items()
    ):
        raise ValueError("parser_versions must map non-empty names to non-empty version strings")
    try:
        destination.lstat()
    except FileNotFoundError:
        pass
    else:
        raise BundleError("bundle destination already exists; refusing to overwrite")
    if source == destination or source in destination.parents:
        raise BundleError("bundle destination must not be inside the evidence source")

    source_entries = _source_files(source)
    total_source_bytes = sum(path.stat().st_size for path, _ in source_entries)
    if total_source_bytes > MAX_TOTAL_BYTES:
        raise BundleError(f"source exceeds the {MAX_TOTAL_BYTES}-byte bundle limit")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=destination.parent))
    try:
        records: list[dict[str, object]] = []
        total_copied_bytes = 0
        for source_path, relative in source_entries:
            before = source_path.stat()
            target = staging.joinpath(*PurePosixPath(relative).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            copied_size, digest = _copy_and_hash(source_path, target)
            after = source_path.stat()
            if copied_size != before.st_size or (
                before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns
            ):
                raise BundleError(f"source file changed while bundling: {relative}")
            total_copied_bytes += copied_size
            if total_copied_bytes > MAX_TOTAL_BYTES:
                raise BundleError(f"source exceeds the {MAX_TOTAL_BYTES}-byte bundle limit")
            records.append({
                "path": relative,
                "size_bytes": copied_size,
                "sha256": digest,
                "source_mtime_utc": datetime.fromtimestamp(before.st_mtime, timezone.utc)
                .isoformat(timespec="microseconds")
                .replace("+00:00", "Z"),
            })

        manifest: dict[str, object] = {
            "format": BUNDLE_FORMAT,
            "bundle_id": str(uuid.uuid4()),
            "source_host": clean_text(source_host.strip(), max_len=255),
            "collected_at_utc": _utc_text(collected_at or datetime.now(timezone.utc)),
            "parser_versions": dict(sorted(versions.items())),
            "files": records,
        }
        manifest_bytes = (
            json.dumps(manifest, ensure_ascii=True, sort_keys=True, indent=2) + "\n"
        ).encode("utf-8")
        (staging / MANIFEST_NAME).write_bytes(manifest_bytes)
        (staging / MANIFEST_HASH_NAME).write_text(
            hashlib.sha256(manifest_bytes).hexdigest() + "\n",
            encoding="ascii",
            newline="\n",
        )
        os.rename(staging, destination)
        return manifest
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def _walk_bundle_files(root: Path) -> tuple[set[str], list[str]]:
    found: set[str] = set()
    errors: list[str] = []
    for current, directories, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        for directory in list(directories):
            candidate = current_path / directory
            if _is_reparse_or_link(candidate.lstat()):
                errors.append(f"linked directory is not allowed: {candidate.relative_to(root)}")
                directories.remove(directory)
        for name in names:
            candidate = current_path / name
            relative = candidate.relative_to(root).as_posix()
            try:
                info = candidate.lstat()
            except OSError:
                errors.append(f"cannot inspect bundle file: {relative}")
                continue
            if _is_reparse_or_link(info) or not stat.S_ISREG(info.st_mode):
                errors.append(f"non-regular bundle file: {relative}")
            else:
                found.add(relative)
    return found, errors


def verify_bundle(bundle_dir: str | Path) -> BundleVerification:
    """Verify manifest digest, inventory, sizes, and SHA-256 hashes without writing."""
    root = Path(bundle_dir).expanduser().absolute()
    errors: list[str] = []
    try:
        root_info = root.lstat()
        if _is_reparse_or_link(root_info) or not stat.S_ISDIR(root_info.st_mode):
            raise BundleError("bundle must be a regular directory, not a link or reparse point")
        initial_paths, initial_errors = _walk_bundle_files(root)
        if initial_errors:
            raise BundleError("; ".join(initial_errors))
        manifest_path = root / MANIFEST_NAME
        hash_path = root / MANIFEST_HASH_NAME
        if MANIFEST_NAME not in initial_paths or MANIFEST_HASH_NAME not in initial_paths:
            raise BundleError("bundle manifest or manifest checksum is missing")
        if manifest_path.stat().st_size > 10_000_000 or hash_path.stat().st_size > 128:
            raise BundleError("bundle manifest or manifest checksum exceeds its size limit")
        raw_manifest = manifest_path.read_bytes()
        supplied_digest = hash_path.read_text(encoding="ascii").strip()
        if len(supplied_digest) != 64 or any(ch not in "0123456789abcdef" for ch in supplied_digest):
            raise BundleError("bundle manifest checksum is malformed")
        if not hmac.compare_digest(hashlib.sha256(raw_manifest).hexdigest(), supplied_digest):
            raise BundleError("bundle manifest checksum mismatch")
        manifest = json.loads(raw_manifest)
    except (OSError, UnicodeError, json.JSONDecodeError, BundleError) as exc:
        return BundleVerification(False, root, None, (str(exc),))

    if not isinstance(manifest, dict) or manifest.get("format") != BUNDLE_FORMAT:
        return BundleVerification(False, root, None, ("unsupported or malformed bundle manifest",))
    if (
        not isinstance(manifest.get("bundle_id"), str)
        or not manifest["bundle_id"]
        or not isinstance(manifest.get("source_host"), str)
        or not manifest["source_host"].strip()
        or not _valid_utc_text(manifest.get("collected_at_utc"))
    ):
        return BundleVerification(False, root, None, ("bundle provenance is incomplete or malformed",))
    versions = manifest.get("parser_versions")
    if not isinstance(versions, dict) or any(
        not isinstance(name, str) or not name.strip()
        or not isinstance(version, str) or not version.strip()
        for name, version in versions.items()
    ):
        return BundleVerification(False, root, None, ("bundle parser versions are malformed",))
    files = manifest.get("files")
    if not isinstance(files, list) or len(files) > MAX_FILES:
        return BundleVerification(False, root, None, ("bundle file inventory is malformed",))

    expected: set[str] = {MANIFEST_NAME, MANIFEST_HASH_NAME}
    total_bytes = 0
    for entry in files:
        if not isinstance(entry, dict):
            errors.append("bundle file inventory contains a malformed entry")
            continue
        try:
            relative = _relative_name(entry.get("path"))  # type: ignore[arg-type]
        except BundleError as exc:
            errors.append(str(exc))
            continue
        relative_text = relative.as_posix()
        if relative_text in expected:
            errors.append(f"duplicate bundle path: {relative_text}")
            continue
        expected.add(relative_text)
        size = entry.get("size_bytes")
        digest = entry.get("sha256")
        if not _valid_utc_text(entry.get("source_mtime_utc")):
            errors.append(f"invalid source timestamp in manifest: {relative_text}")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0 or size > MAX_FILE_BYTES:
            errors.append(f"invalid file size in manifest: {relative_text}")
            continue
        if not isinstance(digest, str) or len(digest) != 64 or any(
            ch not in "0123456789abcdef" for ch in digest
        ):
            errors.append(f"invalid SHA-256 in manifest: {relative_text}")
            continue
        total_bytes += size
        if total_bytes > MAX_TOTAL_BYTES:
            errors.append(f"bundle exceeds the {MAX_TOTAL_BYTES}-byte limit")
            break
        target = root.joinpath(*relative.parts)
        try:
            info = target.lstat()
            if _is_reparse_or_link(info) or not stat.S_ISREG(info.st_mode):
                errors.append(f"non-regular artifact: {relative_text}")
                continue
            if info.st_size != size:
                errors.append(f"size mismatch: {relative_text}")
                continue
            actual = hashlib.sha256()
            with target.open("rb") as stream:
                for chunk in iter(lambda: stream.read(_CHUNK_BYTES), b""):
                    actual.update(chunk)
            if not hmac.compare_digest(actual.hexdigest(), digest):
                errors.append(f"SHA-256 mismatch: {relative_text}")
        except OSError:
            errors.append(f"missing or unreadable artifact: {relative_text}")
    actual_paths, walk_errors = _walk_bundle_files(root)
    errors.extend(walk_errors)
    for missing in sorted(expected - actual_paths):
        errors.append(f"missing bundle file: {missing}")
    for extra in sorted(actual_paths - expected):
        errors.append(f"unlisted bundle file: {extra}")
    return BundleVerification(not errors, root, manifest, tuple(errors))


def require_verified_bundle(bundle_dir: str | Path) -> BundleVerification:
    result = verify_bundle(bundle_dir)
    if not result.ok:
        raise BundleError("; ".join(result.errors))
    return result
