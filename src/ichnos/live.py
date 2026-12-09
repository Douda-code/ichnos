from __future__ import annotations

import os
import socket
import stat
import sys
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

import psutil

from ichnos.sanitize import clean_text, normalize_image

DEFAULT_SNAPSHOT_LIMIT = 200
POINT_IN_TIME_NOTE = (
    "Point-in-time snapshot only; it reflects live state at capture time "
    "and does not replace retained event logs."
)

_ACCESS_DENIED = object()
_PROCESS_ATTRS = (
    "pid",
    "ppid",
    "name",
    "exe",
    "username",
    "create_time",
    "status",
    "cmdline",
)

if sys.platform == "win32":
    import winreg

    _REGISTRY_LOCATIONS: tuple[tuple[int, str, str, str], ...] = (
        (
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "user",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "user",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "machine",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "machine",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "machine",
            r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
    )
else:
    winreg = None  # type: ignore[assignment]
    _REGISTRY_LOCATIONS = ()


def _utc_text(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _bound_limit(limit: int) -> int:
    return max(1, min(DEFAULT_SNAPSHOT_LIMIT, int(limit)))


def _command_name_from_cmdline(cmdline: object) -> str | None:
    if not isinstance(cmdline, (list, tuple)) or not cmdline:
        return None
    first = str(cmdline[0]).strip()
    if not first:
        return None
    name = PureWindowsPath(first).name or first
    return clean_text(name)


def _format_create_time(raw_value: object) -> tuple[str | None, bool]:
    if raw_value is _ACCESS_DENIED:
        return None, True
    if not isinstance(raw_value, (int, float)) or raw_value <= 0:
        return None, False
    try:
        dt = datetime.fromtimestamp(float(raw_value), tz=timezone.utc)
    except (OSError, OverflowError, ValueError):
        return None, False
    return _utc_text(dt), False


def _family_name(family: object) -> str:
    if family == socket.AF_INET:
        return "ipv4"
    if family == socket.AF_INET6:
        return "ipv6"
    return clean_text(str(getattr(family, "name", family)))


def _protocol_name(sock_type: object) -> str:
    if sock_type == socket.SOCK_STREAM:
        return "tcp"
    if sock_type == socket.SOCK_DGRAM:
        return "udp"
    return clean_text(str(getattr(sock_type, "name", sock_type)))


def _endpoint(addr: object) -> tuple[str | None, int | None]:
    if not addr:
        return None, None
    ip = getattr(addr, "ip", None)
    port = getattr(addr, "port", None)
    if ip is None and isinstance(addr, tuple) and len(addr) >= 2:
        ip, port = addr[0], addr[1]
    clean_ip = clean_text(str(ip)) if ip else None
    clean_port = int(port) if isinstance(port, int) and not isinstance(port, bool) else None
    return clean_ip, clean_port


def _is_reparse_point(file_stat: os.stat_result) -> bool:
    attributes = getattr(file_stat, "st_file_attributes", 0)
    return stat.S_ISLNK(file_stat.st_mode) or bool(attributes & 0x400)


def _default_startup_dirs() -> tuple[tuple[str, str, Path], ...]:
    if sys.platform != "win32":
        return ()
    dirs: list[tuple[str, str, Path]] = []
    app_data = os.environ.get("APPDATA")
    if app_data:
        dirs.append(
            (
                "user",
                "user_startup_folder",
                Path(app_data) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            )
        )
    program_data = os.environ.get("ProgramData")
    if program_data:
        dirs.append(
            (
                "machine",
                "all_users_startup_folder",
                Path(program_data) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            )
        )
    return tuple(dirs)


def _read_winreg_run_keys() -> tuple[list[dict[str, object]], list[dict[str, str]], set[str]]:
    if winreg is None:
        return [], [{"source": "windows_registry", "reason": "unsupported_platform"}], {"registry_run_keys"}

    items: list[dict[str, object]] = []
    unavailable_sources: list[dict[str, str]] = []
    unavailable_fields: set[str] = set()

    for root_key, subkey, scope, display_name in _REGISTRY_LOCATIONS:
        try:
            with winreg.OpenKey(root_key, subkey, 0, winreg.KEY_READ) as handle:
                _, value_count, _ = winreg.QueryInfoKey(handle)
                for index in range(value_count):
                    try:
                        name, value, _ = winreg.EnumValue(handle, index)
                    except OSError:
                        unavailable_fields.add("startup_value")
                        continue
                    entry_unavailable: list[str] = []
                    clean_name = clean_text(str(name)) if name else "(default)"
                    if isinstance(value, str):
                        clean_value: str | None = clean_text(value)
                    elif value is None:
                        clean_value = None
                        entry_unavailable.append("value")
                        unavailable_fields.add("value")
                    else:
                        clean_value = clean_text(str(value))
                    items.append(
                        {
                            "location": display_name,
                            "scope": scope,
                            "kind": "registry",
                            "name": clean_name,
                            "value": clean_value,
                            "unavailable_fields": entry_unavailable,
                        }
                    )
        except FileNotFoundError:
            continue
        except (PermissionError, OSError) as exc:
            unavailable_sources.append({"source": display_name, "reason": type(exc).__name__})
            unavailable_fields.add("registry_run_keys")
    return items, unavailable_sources, unavailable_fields


def snapshot_processes(
    limit: int = DEFAULT_SNAPSHOT_LIMIT,
    *,
    process_iter: Callable[..., Iterable[Any]] | None = None,
    now: Callable[[], datetime] | None = None,
) -> dict[str, object]:
    """Capture a bounded, timestamped snapshot of live processes."""
    cap = _bound_limit(limit)
    clock = now or (lambda: datetime.now(timezone.utc))
    iterator = process_iter or psutil.process_iter
    captured_at = _utc_text(clock())

    items: list[dict[str, object]] = []
    unavailable_union: set[str] = set()
    exited_during_scan = 0

    for proc in iterator(_PROCESS_ATTRS, ad_value=_ACCESS_DENIED):
        try:
            info = proc.info if hasattr(proc, "info") else proc
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            exited_during_scan += 1
            continue
        except psutil.AccessDenied:
            unavailable_union.add("process")
            continue

        if not isinstance(info, dict):
            continue

        item_unavailable: list[str] = []

        pid_raw = info.get("pid")
        pid = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else None

        ppid_raw = info.get("ppid", _ACCESS_DENIED)
        if ppid_raw is _ACCESS_DENIED:
            ppid = None
            item_unavailable.append("ppid")
        elif isinstance(ppid_raw, int) and not isinstance(ppid_raw, bool):
            ppid = ppid_raw
        else:
            ppid = None

        name_raw = info.get("name", _ACCESS_DENIED)
        if name_raw is _ACCESS_DENIED:
            name = None
            item_unavailable.append("name")
        elif isinstance(name_raw, str) and name_raw.strip():
            name = clean_text(name_raw)
        else:
            name = None

        exe_raw = info.get("exe", _ACCESS_DENIED)
        if exe_raw is _ACCESS_DENIED:
            exe = None
            item_unavailable.append("exe")
        else:
            normalized_exe = normalize_image(str(exe_raw)) if exe_raw is not None else None
            exe = clean_text(normalized_exe) if normalized_exe else None
            if exe is None:
                item_unavailable.append("exe")

        user_raw = info.get("username", _ACCESS_DENIED)
        if user_raw is _ACCESS_DENIED:
            username = None
            item_unavailable.append("username")
        elif isinstance(user_raw, str) and user_raw.strip():
            username = clean_text(user_raw)
        else:
            username = None
            item_unavailable.append("username")

        create_time_utc, create_denied = _format_create_time(info.get("create_time", _ACCESS_DENIED))
        if create_denied or create_time_utc is None:
            item_unavailable.append("create_time_utc")

        status_raw = info.get("status", _ACCESS_DENIED)
        if status_raw is _ACCESS_DENIED:
            proc_status = None
            item_unavailable.append("status")
        elif isinstance(status_raw, str) and status_raw.strip():
            proc_status = clean_text(status_raw)
        else:
            proc_status = None

        cmd_raw = info.get("cmdline", _ACCESS_DENIED)
        if cmd_raw is _ACCESS_DENIED:
            command_name = None
            item_unavailable.append("command_name")
        else:
            # Retain only the executable token, never full command-line arguments.
            command_name = _command_name_from_cmdline(cmd_raw)

        item_unavailable.sort()
        unavailable_union.update(item_unavailable)
        items.append(
            {
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "exe": exe,
                "command_name": command_name,
                "username": username,
                "status": proc_status,
                "create_time_utc": create_time_utc,
                "unavailable_fields": item_unavailable,
            }
        )

    items.sort(key=lambda item: (item["pid"] if isinstance(item["pid"], int) else -1, str(item["name"] or "")))
    total_observed = len(items)
    truncated = total_observed > cap
    return {
        "snapshot_time_utc": captured_at,
        "point_in_time": True,
        "items": items[:cap],
        "total_observed": total_observed,
        "exited_during_scan": exited_during_scan,
        "unavailable_fields": sorted(unavailable_union),
        "truncated": truncated,
        "note": POINT_IN_TIME_NOTE,
    }


def snapshot_connections(
    limit: int = DEFAULT_SNAPSHOT_LIMIT,
    *,
    net_connections: Callable[..., Iterable[Any]] | None = None,
    process_factory: Callable[[int], Any] | None = None,
    now: Callable[[], datetime] | None = None,
) -> dict[str, object]:
    """Capture a bounded, timestamped snapshot of live network connections and listeners."""
    cap = _bound_limit(limit)
    clock = now or (lambda: datetime.now(timezone.utc))
    reader = net_connections or (lambda: psutil.net_connections(kind="inet"))
    make_process = process_factory or psutil.Process
    captured_at = _utc_text(clock())

    try:
        raw_connections = list(reader())
    except (psutil.AccessDenied, PermissionError, OSError, RuntimeError) as exc:
        return {
            "snapshot_time_utc": captured_at,
            "point_in_time": True,
            "connections": [],
            "listeners": [],
            "total_connections": 0,
            "total_listeners": 0,
            "unavailable_fields": ["connections", "listeners"],
            "unavailable_reason": type(exc).__name__,
            "truncated": False,
            "note": POINT_IN_TIME_NOTE,
        }

    pid_name_cache: dict[int, str | None] = {}

    def resolve_process_name(pid: int | None) -> str | None:
        if pid is None:
            return None
        if pid in pid_name_cache:
            return pid_name_cache[pid]
        try:
            raw_name = make_process(pid).name()
            resolved = clean_text(raw_name) if raw_name else None
        except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied, PermissionError, OSError):
            resolved = None
        pid_name_cache[pid] = resolved
        return resolved

    connections: list[dict[str, object]] = []
    listeners: list[dict[str, object]] = []
    unavailable_union: set[str] = set()

    for conn in raw_connections:
        pid_raw = getattr(conn, "pid", None)
        pid = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else None
        process_name = resolve_process_name(pid)
        family = _family_name(getattr(conn, "family", ""))
        protocol = _protocol_name(getattr(conn, "type", ""))
        local_address, local_port = _endpoint(getattr(conn, "laddr", ()))
        remote_address, remote_port = _endpoint(getattr(conn, "raddr", ()))
        status = clean_text(str(getattr(conn, "status", "") or "NONE"))

        entry_unavailable: list[str] = []
        if pid is None:
            entry_unavailable.append("pid")
            entry_unavailable.append("process_name")
        elif process_name is None:
            entry_unavailable.append("process_name")
        unavailable_union.update(entry_unavailable)

        record: dict[str, object] = {
            "pid": pid,
            "process_name": process_name,
            "family": family,
            "protocol": protocol,
            "local_address": local_address,
            "local_port": local_port,
            "remote_address": remote_address,
            "remote_port": remote_port,
            "status": status,
            "unavailable_fields": entry_unavailable,
        }
        is_listener = status == "LISTEN" or (
            protocol == "udp" and local_address is not None and remote_address is None
        )
        if is_listener:
            listeners.append(record)
        else:
            connections.append(record)

    def sort_key(item: dict[str, object]) -> tuple[object, ...]:
        return (
            item["pid"] if isinstance(item["pid"], int) else -1,
            str(item["protocol"]),
            str(item["local_address"] or ""),
            item["local_port"] if isinstance(item["local_port"], int) else -1,
            str(item["remote_address"] or ""),
            item["remote_port"] if isinstance(item["remote_port"], int) else -1,
            str(item["status"]),
        )

    connections.sort(key=sort_key)
    listeners.sort(key=sort_key)
    total_connections = len(connections)
    total_listeners = len(listeners)
    truncated = total_connections > cap or total_listeners > cap

    return {
        "snapshot_time_utc": captured_at,
        "point_in_time": True,
        "connections": connections[:cap],
        "listeners": listeners[:cap],
        "total_connections": total_connections,
        "total_listeners": total_listeners,
        "unavailable_fields": sorted(unavailable_union),
        "unavailable_reason": None,
        "truncated": truncated,
        "note": POINT_IN_TIME_NOTE,
    }


def snapshot_startup_items(
    limit: int = DEFAULT_SNAPSHOT_LIMIT,
    *,
    registry_reader: Callable[[], tuple[list[dict[str, object]], list[dict[str, str]], set[str]]] | None = None,
    startup_dirs: Iterable[tuple[str, str, Path]] | None = None,
    now: Callable[[], datetime] | None = None,
) -> dict[str, object]:
    """Capture a bounded, timestamped, read-only snapshot of startup entries."""
    cap = _bound_limit(limit)
    clock = now or (lambda: datetime.now(timezone.utc))
    captured_at = _utc_text(clock())

    read_registry = registry_reader or _read_winreg_run_keys
    items, unavailable_sources, unavailable_fields = read_registry()
    items = list(items)
    unavailable_sources = list(unavailable_sources)
    unavailable_fields = set(unavailable_fields)

    dirs = tuple(startup_dirs) if startup_dirs is not None else _default_startup_dirs()
    for scope, label, folder in dirs:
        try:
            folder_stat = os.stat(folder, follow_symlinks=False)
            if _is_reparse_point(folder_stat) or not stat.S_ISDIR(folder_stat.st_mode):
                unavailable_sources.append({"source": label, "reason": "not_a_regular_directory"})
                unavailable_fields.add("startup_folder")
                continue
            with os.scandir(folder) as entries:
                for entry in entries:
                    try:
                        entry_stat = entry.stat(follow_symlinks=False)
                        if _is_reparse_point(entry_stat) or not stat.S_ISREG(entry_stat.st_mode):
                            continue
                        if entry.name.casefold() == "desktop.ini":
                            continue
                        items.append(
                            {
                                "location": label,
                                "scope": scope,
                                "kind": "folder",
                                "name": clean_text(entry.name),
                                "value": clean_text(str(Path(entry.path))),
                                "unavailable_fields": [],
                            }
                        )
                    except (PermissionError, OSError):
                        unavailable_fields.add("startup_folder_entry")
        except FileNotFoundError:
            continue
        except (PermissionError, OSError) as exc:
            unavailable_sources.append({"source": label, "reason": type(exc).__name__})
            unavailable_fields.add("startup_folder")

    items.sort(key=lambda item: (str(item["scope"]), str(item["location"]), str(item["name"])))
    total_observed = len(items)
    truncated = total_observed > cap
    return {
        "snapshot_time_utc": captured_at,
        "point_in_time": True,
        "items": items[:cap],
        "total_observed": total_observed,
        "unavailable_sources": unavailable_sources,
        "unavailable_fields": sorted(unavailable_fields),
        "truncated": truncated,
        "note": POINT_IN_TIME_NOTE,
    }


def capture_live_snapshot(limit: int = DEFAULT_SNAPSHOT_LIMIT) -> dict[str, object]:
    """Capture processes, connections/listeners, and startup items together."""
    captured_at = _utc_text(datetime.now(timezone.utc))
    return {
        "snapshot_time_utc": captured_at,
        "point_in_time": True,
        "processes": snapshot_processes(limit=limit),
        "network": snapshot_connections(limit=limit),
        "startup_items": snapshot_startup_items(limit=limit),
        "note": POINT_IN_TIME_NOTE,
    }
