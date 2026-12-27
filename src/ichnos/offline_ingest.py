from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import shutil
import tempfile

from ichnos.chromium_history import PARSER_VERSION as CHROMIUM_PARSER_VERSION
from ichnos.chromium_history import parse_chromium_history
from ichnos.offline_bundle import require_verified_bundle
from ichnos.schema.event import Event


@dataclass(frozen=True)
class OfflineImportResult:
    bundle_id: str
    source_host: str
    artifacts_parsed: int
    events: tuple[Event, ...]
    skipped_rows: int
    truncated: bool


def parse_offline_bundle(bundle_dir: str | Path) -> OfflineImportResult:
    """Verify and parse supported artifacts from an offline bundle without modifying it."""
    verified = require_verified_bundle(bundle_dir)
    assert verified.manifest is not None
    manifest = verified.manifest
    bundle_id = manifest.get("bundle_id")
    source_host = manifest.get("source_host")
    entries = manifest.get("files")
    if not isinstance(bundle_id, str) or not isinstance(source_host, str) or not isinstance(entries, list):
        raise ValueError("offline bundle provenance is incomplete")

    events: list[Event] = []
    artifacts_parsed = 0
    skipped_rows = 0
    truncated = False
    source_artifacts: list[tuple[Path, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("offline bundle file inventory contains a malformed entry")
        relative_name = entry.get("path")
        digest = entry.get("sha256")
        if not isinstance(relative_name, str) or not isinstance(digest, str):
            raise ValueError("offline bundle file inventory contains invalid metadata")
        relative = PurePosixPath(relative_name)
        parts = tuple(part.casefold() for part in relative.parts)
        filename = relative.name.casefold()
        if "browser" not in parts or "chromium" not in parts:
            continue
        if filename not in {"history", "history.sqlite", "history.db"}:
            continue
        source_path = verified.root.joinpath(*relative.parts)
        source_artifacts.append((source_path, digest))
        with tempfile.TemporaryDirectory(prefix="ichnos-chromium-") as temporary:
            copied_path = Path(temporary) / source_path.name
            for suffix in ("", "-wal", "-shm", "-journal"):
                source_component = Path(str(source_path) + suffix)
                if source_component.exists():
                    shutil.copyfile(source_component, Path(str(copied_path) + suffix))
            result = parse_chromium_history(
                copied_path,
                artifact_path=relative_name,
                artifact_sha256=digest,
                source_host=source_host,
                bundle_id=bundle_id,
            )
        events.extend(result.events)
        skipped_rows += result.skipped_rows
        truncated |= result.truncated
        artifacts_parsed += 1
    reverified = require_verified_bundle(bundle_dir)
    if reverified.manifest != manifest:
        raise ValueError("offline bundle changed while Chromium history was being imported")
    for artifact, expected_digest in source_artifacts:
        digest_state = hashlib.sha256()
        with artifact.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest_state.update(chunk)
        digest = digest_state.hexdigest()
        if digest != expected_digest:
            raise ValueError(f"offline artifact changed while importing: {artifact.name}")
    return OfflineImportResult(
        bundle_id=bundle_id,
        source_host=source_host,
        artifacts_parsed=artifacts_parsed,
        events=tuple(events),
        skipped_rows=skipped_rows,
        truncated=truncated,
    )


def supported_parser_versions() -> dict[str, str]:
    return {"chromium_history": CHROMIUM_PARSER_VERSION}
