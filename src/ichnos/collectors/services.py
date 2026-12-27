from __future__ import annotations

import hashlib
import os
import platform
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import psutil

from ichnos.sanitize import clean_text, normalize_image
from ichnos.schema.event import Event


@dataclass(frozen=True)
class ServiceReadResult:
    events: list[Event]
    enumerated: int
    skipped: int = 0
    errors: list[str] = field(default_factory=list)


def _iso_utc(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _read_attr(service: Any, attr: str, unavailable: list[str]) -> object:
    getter = getattr(service, attr, None)
    if not callable(getter):
        unavailable.append(attr)
        return None
    try:
        return getter()
    except (psutil.AccessDenied, PermissionError, OSError):
        unavailable.append(attr)
        return None


def _extract_service_event(
    service: Any,
    *,
    host: str,
    observed_at: datetime,
) -> tuple[Event | None, bool]:
    """Build one Event from a Windows service handle; returns (event, disappeared)."""
    try:
        raw_name = service.name()
    except (psutil.NoSuchProcess, FileNotFoundError):
        return None, True
    except (psutil.AccessDenied, PermissionError, OSError):
        return None, False

    name = clean_text(str(raw_name), max_len=256) if raw_name else ""
    if not name:
        return None, False

    unavailable: list[str] = []
    try:
        display_raw = _read_attr(service, "display_name", unavailable)
        binpath_raw = _read_attr(service, "binpath", unavailable)
        user_raw = _read_attr(service, "username", unavailable)
        start_raw = _read_attr(service, "start_type", unavailable)
        status_raw = _read_attr(service, "status", unavailable)
        pid_raw = _read_attr(service, "pid", unavailable)
    except (psutil.NoSuchProcess, FileNotFoundError):
        return None, True

    display_name = clean_text(str(display_raw)) if display_raw else None
    binpath = clean_text(str(binpath_raw), max_len=500) if binpath_raw else None
    username = clean_text(str(user_raw)) if user_raw else None
    start_type = clean_text(str(start_raw), max_len=64) if start_raw else None
    status = clean_text(str(status_raw), max_len=64) if status_raw else None
    pid = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) and pid_raw > 0 else None

    image = _image_from_binpath(binpath)
    details: dict[str, object] = {
        "service_name": name,
        "observed_at_utc": _iso_utc(observed_at),
    }
    if display_name:
        details["display_name"] = display_name
    if binpath:
        details["binpath"] = binpath
    if start_type:
        details["start_type"] = start_type
    if status:
        details["status"] = status
    if unavailable:
        details["unavailable_fields"] = sorted(unavailable)

    identity_input = "\0".join(
        [name, binpath or "", start_type or "", status or "", username or ""]
    )
    identity = hashlib.sha256(identity_input.encode("utf-8", errors="surrogatepass")).hexdigest()[:16]
    return (
        Event(
            event_id=f"service:{host}:{identity}:{_iso_utc(observed_at)}",
            timestamp=observed_at,
            host=host,
            source="windows_services",
            source_event_id=0,
            category="service_entry",
            pid=pid,
            image=image,
            command_line=binpath,
            user=username,
            details=details,
            raw="",
        ),
        False,
    )


def _image_from_binpath(binpath: str | None) -> str | None:
    if not binpath:
        return None
    text = binpath.strip()
    if text.startswith('"'):
        token = text[1:].split('"', 1)[0]
    else:
        token = text.split(None, 1)[0]
    return normalize_image(token)


def read_service_events(
    max_events: int = 1000,
    *,
    service_iter: Callable[[], Iterable[Any]] | None = None,
    now: Callable[[], datetime] | None = None,
) -> ServiceReadResult:
    """Enumerate Windows services in read-only mode and return Events."""
    if service_iter is None and sys.platform != "win32":
        return ServiceReadResult(events=[], enumerated=0, errors=["unsupported_platform"])

    clock = now or (lambda: datetime.now(timezone.utc))
    observed_at = clock()
    host = os.environ.get("COMPUTERNAME") or platform.node() or "unknown"
    iterator = service_iter or psutil.win_service_iter

    events: list[Event] = []
    errors: list[str] = []
    enumerated = 0
    skipped = 0
    cap = max(0, int(max_events))

    try:
        services = list(iterator())
    except (psutil.AccessDenied, PermissionError, OSError, RuntimeError) as exc:
        return ServiceReadResult(
            events=[],
            enumerated=0,
            errors=[f"service enumeration failed: {type(exc).__name__}"],
        )

    for service in services:
        if enumerated >= cap:
            errors.append("max_events reached")
            break
        event, disappeared = _extract_service_event(service, host=host, observed_at=observed_at)
        if disappeared:
            skipped += 1
            continue
        if event is None:
            skipped += 1
            errors.append("service access denied")
            continue
        enumerated += 1
        events.append(event)

    return ServiceReadResult(
        events=events,
        enumerated=enumerated,
        skipped=skipped,
        errors=errors,
    )
