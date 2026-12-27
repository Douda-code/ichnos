from __future__ import annotations

from types import SimpleNamespace

import pytest

from ichnos.collectors.sysmon import read_sysmon_config_summary
from ichnos.windows import system_tool_path


def test_windows_system_executables_are_resolved_to_system32(tmp_path, monkeypatch) -> None:
    system32 = tmp_path / "System32"
    system32.mkdir()
    names = ("wevtutil.exe", "schtasks.exe", "auditpol.exe", "reg.exe")
    for name in names:
        (system32 / name).write_bytes(b"fixture")
    powershell = system32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    powershell.parent.mkdir(parents=True)
    powershell.write_bytes(b"fixture")
    monkeypatch.setattr("ichnos.windows.sys.platform", "win32")
    monkeypatch.setenv("SystemRoot", str(tmp_path))

    for name in names:
        assert system_tool_path(name.removesuffix(".exe")) == str((system32 / name).resolve())
    assert system_tool_path("powershell") == str(powershell.resolve())


def test_missing_windows_system_executable_fails_instead_of_using_path(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("ichnos.windows.sys.platform", "win32")
    monkeypatch.setenv("SystemRoot", str(tmp_path))

    with pytest.raises(FileNotFoundError, match="System32"):
        system_tool_path("schtasks")


def test_non_windows_system_tool_resolution_keeps_test_runner_compatibility(monkeypatch) -> None:
    monkeypatch.setattr("ichnos.windows.sys.platform", "linux")
    assert system_tool_path("wevtutil") == "wevtutil"


def test_sysmon_configuration_query_uses_a_verified_absolute_executable(
    tmp_path,
    monkeypatch,
) -> None:
    executable = tmp_path / "Sysmon64.exe"
    executable.write_bytes(b"fixture")
    monkeypatch.setattr("ichnos.collectors.sysmon.sys.platform", "win32")
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    observed: list[str] = []

    def run(args, **_kwargs):
        observed.append(args[0])
        return SimpleNamespace(returncode=0, stdout="SHA256=" + "a" * 64, stderr="")

    monkeypatch.setattr("ichnos.collectors.sysmon.subprocess.run", run)
    assert read_sysmon_config_summary() is not None
    assert observed == [str(executable.resolve())]
