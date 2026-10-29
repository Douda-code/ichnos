from __future__ import annotations

import hashlib
import os
import platform
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from ichnos.schema.event import Event

_MAX_STREAM_CHARS = 4096
_DEFAULT_EXTENSIONS = frozenset(
    {
        ".exe", ".msi", ".msix", ".appx", ".bat", ".cmd", ".ps1", ".vbs",
        ".js", ".jse", ".wsf", ".hta", ".lnk", ".scr", ".dll", ".jar",
        ".iso", ".img", ".vhd", ".zip", ".7z", ".rar", ".tar", ".gz",
        ".xz", ".bz2", ".docm", ".xlsm", ".pptm", ".dotm", ".xlam",
        ".one", ".pdf",
    }
)
_ZONE_FIELDS_RE = re.compile(r"(ZoneId|ReferrerUrl|HostUrl)=(\S*)")


@dataclass(frozen=True)
class DownloadTagResult:
    events: list[Event]
    scanned: int
    tagged: int
    skipped_by_extension: int
    errors: list[str]


def parse_zone_identifier(text: str) -> dict[str, str]:
    """Parse the useful, secret-stripped fields from a Zone.Identifier stream."""
    bounded = text[:_MAX_STREAM_CHARS]
    if "[ZoneTransfer]" not in bounded:
        return {}

    fields = {key: value for key, value in _ZONE_FIELDS_RE.findall(bounded)}
    result: dict[str, str] = {}
    if "ZoneId" in fields:
        result["zone_id"] = fields["ZoneId"]

    stripped_any = False
    for source_key, result_key in (
        ("ReferrerUrl", "referrer_url"),
        ("HostUrl", "host_url"),
    ):
        value = fields.get(source_key)
        if value is None:
            continue
        try:
            result[result_key] = _strip_url_secrets(value)
            stripped_any |= "?" in value or "#" in value
        except ValueError:
            # Malformed IPv6/URL text should not prevent any other fields being used.
            result[result_key] = value.split("?", 1)[0].split("#", 1)[0]
            stripped_any |= "?" in value or "#" in value

    if stripped_any:
        result["url_query_stripped"] = "true"
    return result


def read_download_tags(
    root: str,
    extensions: frozenset[str] | None = None,
    max_files: int = 2000,
    hash_files: bool = False,
    max_hash_bytes: int = 200_000_000,
) -> DownloadTagResult:
    """Read top-level Zone.Identifier streams without opening target files."""
    allowed_extensions = (
        _DEFAULT_EXTENSIONS
        if extensions is None
        else frozenset(
            ext.casefold() if ext.startswith(".") else f".{ext.casefold()}"
            for ext in extensions
        )
    )
    events: list[Event] = []
    errors: list[str] = []
    scanned = tagged = skipped_by_extension = 0
    host = os.environ.get("COMPUTERNAME") or platform.node()
    observed_at = datetime.now(timezone.utc)
    absolute_root = os.path.abspath(root)

    try:
        root_stat = os.stat(absolute_root, follow_symlinks=False)
        if _is_reparse_point(root_stat) or not stat.S_ISDIR(root_stat.st_mode):
            return DownloadTagResult(events, 0, 0, 0, ["root is not a regular directory"])
        with os.scandir(absolute_root) as entries:
            for entry in entries:
                try:
                    file_stat = entry.stat(follow_symlinks=False)
                    if _is_reparse_point(file_stat) or not stat.S_ISREG(file_stat.st_mode):
                        continue
                    extension = os.path.splitext(entry.name)[1].casefold()
                    if extension not in allowed_extensions:
                        skipped_by_extension += 1
                        continue
                    if scanned >= max(0, max_files):
                        errors.append("max_files reached")
                        break
                    scanned += 1
                    path = os.path.abspath(entry.path)
                    stream_path = f"{path}:Zone.Identifier"
                    try:
                        with open(
                            stream_path,
                            "r",
                            encoding="utf-8",
                            errors="replace",
                            newline="",
                        ) as stream:
                            stream_text = stream.read(_MAX_STREAM_CHARS)
                    except (FileNotFoundError, OSError):
                        # Missing streams are the ordinary case, not a scan failure.
                        continue

                    details = parse_zone_identifier(stream_text)
                    if not details:
                        continue
                    tagged += 1
                    if hasattr(file_stat, "st_birthtime"):
                        creation_seconds = file_stat.st_birthtime
                        time_source = "filesystem_creation_time"
                    else:
                        creation_seconds = file_stat.st_ctime
                        time_source = "filesystem_creation_time"
                    creation_time = datetime.fromtimestamp(creation_seconds, timezone.utc)
                    modified_time = datetime.fromtimestamp(file_stat.st_mtime, timezone.utc)
                    compact_creation = creation_time.strftime("%Y%m%dT%H%M%S%fZ")

                    file_hash: str | None = None
                    if hash_files and file_stat.st_size <= max_hash_bytes:
                        try:
                            digest = hashlib.sha256()
                            total_read = 0
                            with open(path, "rb") as file_stream:
                                for chunk in iter(lambda: file_stream.read(1024 * 1024), b""):
                                    total_read += len(chunk)
                                    if total_read > max_hash_bytes:
                                        break
                                    digest.update(chunk)
                            if total_read <= max_hash_bytes:
                                file_hash = digest.hexdigest()
                        except OSError:
                            errors.append("file hash error: OSError")

                    details.update(
                        {
                            "target_file": path,
                            "file_name": entry.name,
                            "file_size": str(file_stat.st_size),
                            "modified_utc": _iso_utc(modified_time),
                            "observed_at_utc": _iso_utc(observed_at),
                            "time_source": time_source,
                        }
                    )
                    identity = hashlib.sha256(
                        f"{path}\0{stream_text}".encode("utf-8", errors="surrogatepass")
                    ).hexdigest()[:16]
                    events.append(
                        Event(
                            event_id=f"zonetag:{host}:{identity}:{compact_creation}",
                            timestamp=creation_time,
                            host=host,
                            source="zone_identifier",
                            source_event_id=0,
                            category="download_tag",
                            file_hash=file_hash,
                            details=details,
                            # Stream text is evidence and may contain secrets; never send it to an LLM or external service.
                            raw=stream_text,
                        )
                    )
                except Exception as exc:
                    # Keep errors short and omit paths or stream contents, which are untrusted.
                    errors.append(f"file processing error: {type(exc).__name__}")
    except Exception as exc:
        errors.append(f"directory scan error: {type(exc).__name__}")

    return DownloadTagResult(events, scanned, tagged, skipped_by_extension, errors)


def _is_reparse_point(file_stat: os.stat_result) -> bool:
    # Windows junctions are reparse points even when they are not reported as symlinks.
    attributes = getattr(file_stat, "st_file_attributes", 0)
    return stat.S_ISLNK(file_stat.st_mode) or bool(attributes & 0x400)


def _iso_utc(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _strip_url_secrets(value: str) -> str:
    parsed = urlsplit(value)
    hostname = parsed.hostname
    if hostname is None:
        netloc = ""
    else:
        host = f"[{hostname}]" if ":" in hostname else hostname
        port = f":{parsed.port}" if parsed.port is not None else ""
        netloc = host + port
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
