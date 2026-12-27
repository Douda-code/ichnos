from __future__ import annotations

import os
import re
import sys
from pathlib import Path


def system_tool_path(name: str) -> str:
    """Resolve Windows system executables without relying on PATH search."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError("system tool name must be a simple executable name")
    if sys.platform != "win32":
        return name
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        raise FileNotFoundError("SystemRoot is not set")
    executable_name = name if Path(name).suffix else f"{name}.exe"
    relative_path = (
        Path("WindowsPowerShell") / "v1.0" / executable_name
        if executable_name.casefold() == "powershell.exe"
        else Path(executable_name)
    )
    executable = Path(system_root) / "System32" / relative_path
    if not executable.is_file():
        raise FileNotFoundError(f"Windows system executable is missing: {executable}")
    return str(executable.resolve())
