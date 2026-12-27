from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ichnos.sanitize import clean_text
from ichnos.schema.event import Event
from ichnos.windows import system_tool_path

TOOL_VERSION = "1"
DEFAULT_MAX_FILE_BYTES = 200_000_000
MAX_YARA_MATCHES = 100
_CHUNK_BYTES = 1024 * 1024


def _utc_text(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _is_reparse_point(file_stat: os.stat_result) -> bool:
    attributes = getattr(file_stat, "st_file_attributes", 0)
    return stat.S_ISLNK(file_stat.st_mode) or bool(attributes & 0x400)


def _validate_named_regular_file(
    path: str,
    *,
    label: str = "path",
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[str, os.stat_result]:
    if not isinstance(path, str) or not path.strip():
        raise ValueError(f"{label} must be a non-empty file path")
    if "\x00" in path:
        raise ValueError(f"{label} contains invalid null byte")

    abs_path = os.path.abspath(path.strip())
    file_stat = os.stat(abs_path, follow_symlinks=False)
    if _is_reparse_point(file_stat):
        raise ValueError(f"{label} must not be a symlink or reparse point")
    if not stat.S_ISREG(file_stat.st_mode):
        raise ValueError(f"{label} must be a regular file")
    if file_stat.st_size > max_bytes:
        raise ValueError(f"{label} exceeds maximum size of {max_bytes} bytes")
    return abs_path, file_stat


def hash_file(
    path: str,
    *,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    now: Callable[[], datetime] | None = None,
) -> dict[str, object]:
    """Calculate bounded SHA-256 hash and metadata for one named regular file."""
    abs_path, file_stat = _validate_named_regular_file(path, max_bytes=max_bytes)
    clock = now or (lambda: datetime.now(timezone.utc))
    analyzed_at = clock()

    digest = hashlib.sha256()
    total_read = 0
    with open(abs_path, "rb") as stream:
        for chunk in iter(lambda: stream.read(_CHUNK_BYTES), b""):
            total_read += len(chunk)
            if total_read > max_bytes:
                raise ValueError(f"path exceeds maximum size of {max_bytes} bytes")
            digest.update(chunk)

    sha256 = digest.hexdigest()
    return {
        "tool": "hash_file",
        "tool_version": TOOL_VERSION,
        "analyzed_at_utc": _utc_text(analyzed_at),
        "target_file": clean_text(abs_path, max_len=500),
        "file_name": clean_text(Path(abs_path).name, max_len=260),
        "size_bytes": int(file_stat.st_size),
        "input_hash": sha256,
        "sha256": sha256,
    }


def signature_check(
    path: str,
    *,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    runner: Callable[..., Any] | None = None,
    now: Callable[[], datetime] | None = None,
) -> dict[str, object]:
    """Hash one named file first, then inspect its Authenticode signature read-only."""
    clock = now or (lambda: datetime.now(timezone.utc))
    hashed = hash_file(path, max_bytes=max_bytes, now=clock)
    abs_path = os.path.abspath(path.strip())

    result: dict[str, object] = {
        "tool": "signature_check",
        "tool_version": TOOL_VERSION,
        "analyzed_at_utc": hashed["analyzed_at_utc"],
        "target_file": hashed["target_file"],
        "file_name": hashed["file_name"],
        "size_bytes": hashed["size_bytes"],
        "input_hash": hashed["input_hash"],
        "signature_status": "unavailable",
        "status_message": None,
        "signer_subject": None,
        "signer_issuer": None,
        "thumbprint": None,
        "unavailable_reason": None,
    }

    if runner is None and sys.platform != "win32":
        result["unavailable_reason"] = "unsupported_platform"
        return result

    run_cmd = runner or subprocess.run
    script = (
        "Get-AuthenticodeSignature -LiteralPath "
        "([Environment]::GetEnvironmentVariable('ICHNOS_SIG_TARGET')) | "
        "Select-Object @{n='Status';e={$_.Status.ToString()}},StatusMessage,"
        "@{n='Subject';e={$_.SignerCertificate.Subject}},"
        "@{n='Issuer';e={$_.SignerCertificate.Issuer}},"
        "@{n='Thumbprint';e={$_.SignerCertificate.Thumbprint}} | "
        "ConvertTo-Json -Compress"
    )
    env = dict(os.environ, ICHNOS_SIG_TARGET=abs_path)
    try:
        proc = run_cmd(
            [system_tool_path("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            shell=False,
            check=False,
        )
    except (subprocess.TimeoutExpired, PermissionError, OSError) as exc:
        result["unavailable_reason"] = type(exc).__name__
        return result

    if proc.returncode != 0 or not (proc.stdout or "").strip():
        result["unavailable_reason"] = clean_text(
            (proc.stderr or "").strip() or f"powershell_exit_{proc.returncode}",
            max_len=200,
        )
        return result

    try:
        payload = json.loads(proc.stdout.strip())
    except json.JSONDecodeError:
        result["unavailable_reason"] = "invalid_signature_json"
        return result

    if not isinstance(payload, dict):
        result["unavailable_reason"] = "unexpected_signature_payload"
        return result

    status = payload.get("Status")
    result["signature_status"] = clean_text(str(status), max_len=64) if status else "unknown"
    for src_key, dst_key in (
        ("StatusMessage", "status_message"),
        ("Subject", "signer_subject"),
        ("Issuer", "signer_issuer"),
        ("Thumbprint", "thumbprint"),
    ):
        val = payload.get(src_key)
        if isinstance(val, str) and val.strip():
            result[dst_key] = clean_text(val, max_len=300)
    return result


def yara_scan(
    path: str,
    *,
    rule_path: str | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    runner: Callable[..., Any] | None = None,
    python_yara: Any | None = None,
    now: Callable[[], datetime] | None = None,
) -> tuple[dict[str, object], bool]:
    """Hash one named file first, then scan it with a named YARA rule file."""
    clock = now or (lambda: datetime.now(timezone.utc))
    if not rule_path:
        raise ValueError("rule_path is required (no YARA rule file configured)")
    abs_rule, _ = _validate_named_regular_file(rule_path, label="rule_path", max_bytes=10_000_000)
    hashed = hash_file(path, max_bytes=max_bytes, now=clock)
    abs_path = os.path.abspath(path.strip())

    matches: list[dict[str, str]] = []
    truncated = False
    engine_version = "unknown"

    yara_mod = python_yara
    if yara_mod is None and runner is None:
        try:
            import yara as _yara  # type: ignore[import-not-found]
        except ImportError:
            _yara = None
        yara_mod = _yara

    if yara_mod is not None:
        engine_version = clean_text(str(getattr(yara_mod, "__version__", "python-yara")), max_len=64)
        compiled = yara_mod.compile(filepath=abs_rule)
        raw_matches = list(compiled.match(filepath=abs_path, timeout=10))
        truncated = len(raw_matches) > MAX_YARA_MATCHES
        for item in raw_matches[:MAX_YARA_MATCHES]:
            rule_name = clean_text(str(getattr(item, "rule", item)), max_len=200)
            namespace = clean_text(str(getattr(item, "namespace", "default")), max_len=120)
            matches.append({"rule": rule_name, "namespace": namespace})
    else:
        run_cmd = runner or subprocess.run
        proc = None
        for exe in ("yara64", "yara"):
            try:
                proc = run_cmd(
                    [exe, "--no-follow-symlinks", "--timeout=10", abs_rule, abs_path],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    shell=False,
                    check=False,
                )
                engine_version = exe
                break
            except FileNotFoundError:
                continue
        if proc is None:
            raise RuntimeError("YARA engine is not installed")
        if proc.returncode not in (0, 1):
            detail = clean_text((proc.stderr or "").strip() or f"yara_exit_{proc.returncode}", max_len=200)
            raise RuntimeError(f"YARA scan failed: {detail}")
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        truncated = len(lines) > MAX_YARA_MATCHES
        for line in lines[:MAX_YARA_MATCHES]:
            rule_name = clean_text(line.split(None, 1)[0], max_len=200)
            matches.append({"rule": rule_name, "namespace": "default"})

    return (
        {
            "tool": "yara_scan",
            "tool_version": f"{TOOL_VERSION}:{engine_version}",
            "analyzed_at_utc": hashed["analyzed_at_utc"],
            "target_file": hashed["target_file"],
            "file_name": hashed["file_name"],
            "size_bytes": hashed["size_bytes"],
            "input_hash": hashed["input_hash"],
            "rule_file": clean_text(abs_rule, max_len=500),
            "matches": matches,
            "match_count": len(matches),
        },
        truncated,
    )


def build_targeted_event(data: dict[str, object]) -> Event:
    """Create a tool_analysis Event recording tool, version, input hash, and time."""
    host = os.environ.get("COMPUTERNAME") or platform.node() or "unknown"
    analyzed_text = str(data["analyzed_at_utc"])
    analyzed_dt = datetime.fromisoformat(analyzed_text.replace("Z", "+00:00"))
    compact_ts = analyzed_dt.strftime("%Y%m%dT%H%M%S%fZ")
    tool_name = str(data["tool"])
    input_hash = str(data["input_hash"])
    details: dict[str, object] = {
        "tool_name": tool_name,
        "tool_version": str(data.get("tool_version", TOOL_VERSION)),
        "input_hash": input_hash,
        "analyzed_at_utc": analyzed_text,
        "target_file": data.get("target_file"),
        "file_name": data.get("file_name"),
        "size_bytes": data.get("size_bytes"),
    }
    for key in (
        "signature_status",
        "signer_subject",
        "signer_issuer",
        "thumbprint",
        "unavailable_reason",
        "rule_file",
        "match_count",
        "matches",
        "metadata",
    ):
        if key in data and data[key] is not None:
            details[key] = data[key]

    return Event(
        event_id=f"tool:{host}:{tool_name}:{input_hash[:16]}:{compact_ts}",
        timestamp=analyzed_dt,
        host=host,
        source="targeted_analysis",
        source_event_id=0,
        category="tool_analysis",
        image=str(data["target_file"]) if data.get("target_file") else None,
        file_hash=input_hash,
        details=details,
        raw="",
    )
