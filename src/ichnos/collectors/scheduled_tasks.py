from __future__ import annotations

import hashlib
import os
import platform
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ichnos.sanitize import clean_text, normalize_image
from ichnos.schema.event import Event
from ichnos.windows import system_tool_path


@dataclass(frozen=True)
class TaskReadResult:
    events: list[Event]
    enumerated: int
    malformed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _iso_utc(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _local_name(tag: object) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _child_text(parent: ET.Element, *names: str) -> str:
    current: ET.Element | None = parent
    for name in names:
        if current is None:
            return ""
        current = next((child for child in current if _local_name(child.tag) == name), None)
    if current is None or not current.text:
        return ""
    return current.text.strip()


def _decode_output(raw: bytes | str, encoding: str) -> str:
    if isinstance(raw, str):
        return raw
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    return raw.decode(encoding, errors="replace")


def _extract_task_event(
    task: ET.Element,
    *,
    fallback_name: str,
    host: str,
    observed_at: datetime,
) -> Event | None:
    uri = _child_text(task, "RegistrationInfo", "URI")
    task_name = clean_text(uri or fallback_name, max_len=260)
    if not task_name:
        return None

    author = clean_text(_child_text(task, "RegistrationInfo", "Author")) or None
    enabled_raw = _child_text(task, "Settings", "Enabled")
    enabled = clean_text(enabled_raw.lower(), max_len=16) or None

    run_as = clean_text(_child_text(task, "Principals", "Principal", "UserId")) or None
    run_level = clean_text(_child_text(task, "Principals", "Principal", "RunLevel")) or None

    triggers_node = next((child for child in task if _local_name(child.tag) == "Triggers"), None)
    trigger_types = sorted(
        {
            clean_text(_local_name(trigger.tag), max_len=64)
            for trigger in (triggers_node if triggers_node is not None else ())
            if _local_name(trigger.tag)
        }
    )

    actions_node = next((child for child in task if _local_name(child.tag) == "Actions"), None)
    exec_commands: list[str] = []
    exec_arguments: list[str] = []
    other_actions: list[str] = []
    for action in (actions_node if actions_node is not None else ()):
        kind = _local_name(action.tag)
        if kind == "Exec":
            cmd = _child_text(action, "Command")
            args = _child_text(action, "Arguments")
            if cmd:
                exec_commands.append(clean_text(cmd, max_len=300))
            if args:
                exec_arguments.append(clean_text(args, max_len=300))
        elif kind:
            other_actions.append(clean_text(kind, max_len=64))

    primary_command = exec_commands[0] if exec_commands else None
    image = normalize_image(primary_command) if primary_command else None
    full_command: str | None = None
    if primary_command:
        first_args = exec_arguments[0] if exec_arguments else ""
        joined = f"{primary_command} {first_args}".strip() if first_args else primary_command
        full_command = clean_text(joined, max_len=500)

    details: dict[str, object] = {
        "task_name": task_name,
        "observed_at_utc": _iso_utc(observed_at),
    }
    if author:
        details["author"] = author
    if run_as:
        details["run_as"] = run_as
    if run_level:
        details["run_level"] = run_level
    if enabled:
        details["enabled"] = enabled
    if trigger_types:
        details["triggers"] = trigger_types
    if exec_commands:
        details["commands"] = exec_commands[:10]
    if other_actions:
        details["other_actions"] = sorted(set(other_actions))

    identity_input = "\0".join(
        [
            task_name,
            full_command or "",
            run_as or "",
            enabled or "",
            ",".join(trigger_types),
            ",".join(other_actions),
        ]
    )
    identity = hashlib.sha256(identity_input.encode("utf-8", errors="surrogatepass")).hexdigest()[:16]
    raw_xml = ET.tostring(task, encoding="unicode")
    return Event(
        event_id=f"schtask:{host}:{identity}:{_iso_utc(observed_at)}",
        timestamp=observed_at,
        host=host,
        source="scheduled_tasks",
        source_event_id=0,
        category="scheduled_task",
        image=image,
        command_line=full_command,
        user=run_as or author,
        details=details,
        # Task XML may contain paths or account names; never send raw XML to external services or LLMs.
        raw=raw_xml,
    )


def parse_scheduled_tasks_xml(
    xml_text: str,
    *,
    host: str,
    observed_at: datetime,
    max_events: int = 1000,
) -> tuple[list[Event], list[str]]:
    """Parse ``schtasks /Query /XML ONE`` output into scheduled_task Events."""
    stripped = xml_text.strip()
    if not stripped:
        return [], []

    try:
        parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
        root = ET.fromstring(stripped, parser=parser)
    except ET.ParseError as exc:
        return [], [f"malformed scheduled tasks XML: {exc}"]

    root_name = _local_name(root.tag)
    events: list[Event] = []
    malformed: list[str] = []
    cap = max(0, int(max_events))

    if root_name == "Task":
        event = _extract_task_event(root, fallback_name="(unnamed)", host=host, observed_at=observed_at)
        return ([event] if event and cap > 0 else []), []

    if root_name != "Tasks":
        return [], [f"unexpected scheduled tasks root element: {root_name or 'unknown'}"]

    pending_comment = ""
    for child in root:
        if child.tag is ET.Comment:
            pending_comment = (child.text or "").strip()
            continue
        if _local_name(child.tag) != "Task":
            pending_comment = ""
            continue
        if len(events) >= cap:
            malformed.append("max_events reached")
            break
        event = _extract_task_event(
            child,
            fallback_name=pending_comment,
            host=host,
            observed_at=observed_at,
        )
        pending_comment = ""
        if event is None:
            malformed.append("scheduled task missing name")
            continue
        events.append(event)

    return events, malformed


def read_scheduled_task_events(
    max_events: int = 1000,
    *,
    runner: Callable[..., Any] | None = None,
    encoding: str = "mbcs",
    now: Callable[[], datetime] | None = None,
) -> TaskReadResult:
    """Enumerate Windows scheduled tasks via read-only ``schtasks /Query /XML ONE``."""
    if runner is None and sys.platform != "win32":
        return TaskReadResult(events=[], enumerated=0, errors=["unsupported_platform"])

    clock = now or (lambda: datetime.now(timezone.utc))
    observed_at = clock()
    host = os.environ.get("COMPUTERNAME") or platform.node() or "unknown"
    run_cmd = runner or subprocess.run

    try:
        proc = run_cmd(
            [system_tool_path("schtasks"), "/Query", "/XML", "ONE"],
            capture_output=True,
            timeout=30,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return TaskReadResult(events=[], enumerated=0, errors=["schtasks timed out after 30 seconds"])
    except (PermissionError, OSError) as exc:
        return TaskReadResult(
            events=[],
            enumerated=0,
            errors=[f"schtasks execution failed: {type(exc).__name__}"],
        )

    if proc.returncode != 0:
        stderr_text = _decode_output(proc.stderr or b"", encoding).strip()
        message = clean_text(stderr_text) if stderr_text else f"schtasks exited {proc.returncode}"
        return TaskReadResult(events=[], enumerated=0, errors=[message])

    stdout_text = _decode_output(proc.stdout or b"", encoding)
    events, malformed = parse_scheduled_tasks_xml(
        stdout_text,
        host=host,
        observed_at=observed_at,
        max_events=max_events,
    )
    return TaskReadResult(
        events=events,
        enumerated=len(events),
        malformed=malformed,
        errors=[],
    )
