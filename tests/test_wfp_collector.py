from __future__ import annotations

import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from ichnos.collectors.wfp import (
    WFP_HIGH_VOLUME_DISCLOSURE,
    WFP_SUBCATEGORY_GUID,
    build_restore_wfp_audit_command,
    check_wfp_audit_policy,
    enable_wfp_audit_policy,
    parse_auditpol_csv,
    parse_wfp_xml,
    read_wfp_events,
    restore_wfp_audit_policy,
)
from ichnos.config import Settings
from ichnos.ingest import ingest_all, ingest_wfp
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.windows import system_tool_path

_NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'


def _wrap_wfp(event_id: int, record_id: int, data_items: dict[str, str], system_time: str = "2026-12-09T01:30:00.1234567Z") -> str:
    data_xml = "\n    ".join(f'<Data Name="{k}">{v}</Data>' for k, v in data_items.items())
    return f"""<Event {_NS}>
  <System>
    <EventID>{event_id}</EventID>
    <TimeCreated SystemTime="{system_time}" />
    <EventRecordID>{record_id}</EventRecordID>
    <Channel>Security</Channel>
    <Computer>HOST1</Computer>
  </System>
  <EventData>
    {data_xml}
  </EventData>
</Event>"""


def test_parse_5156_and_5154_events_map_device_paths_directions_and_protocols() -> None:
    xml_5156 = _wrap_wfp(
        5156,
        501,
        {
            "ProcessID": "2468",
            "Application": r"\device\harddiskvolume3\windows\system32\curl.exe",
            "Direction": "%%14593",
            "SourceAddress": "10.0.0.15",
            "SourcePort": "54321",
            "DestAddress": "203.0.113.10",
            "DestPort": "443",
            "Protocol": "6",
            "FilterRTID": "12345",
            "LayerName": "%%14611",
            "LayerRTID": "48",
            "RemoteUserID": "S-1-0-0",
            "RemoteMachineID": "S-1-0-0",
        },
    )
    ev_5156 = parse_wfp_xml(xml_5156)
    assert ev_5156 is not None
    assert ev_5156.source == "windows_wfp"
    assert ev_5156.source_event_id == 5156
    assert ev_5156.category == "wfp_connection"
    assert ev_5156.pid == 2468
    assert ev_5156.image == r"\device\harddiskvolume3\windows\system32\curl.exe"
    assert ev_5156.details["application_device_path"] == r"\device\harddiskvolume3\windows\system32\curl.exe"
    assert ev_5156.details["direction"] == "outbound"
    assert ev_5156.details["protocol"] == "tcp"
    assert ev_5156.details["protocol_number"] == "6"
    assert ev_5156.details["source_address"] == "10.0.0.15"
    assert ev_5156.details["dest_address"] == "203.0.113.10"
    assert ev_5156.details["dest_port"] == "443"
    assert ev_5156.raw == xml_5156

    xml_5154 = _wrap_wfp(
        5154,
        502,
        {
            "ProcessID": "1357",
            "Application": r"\device\harddiskvolume3\tools\server.exe",
            "SourceAddress": "0.0.0.0",
            "SourcePort": "8080",
            "Protocol": "17",
            "FilterRTID": "99",
            "LayerName": "%%14608",
            "LayerRTID": "36",
        },
    )
    ev_5154 = parse_wfp_xml(xml_5154)
    assert ev_5154 is not None
    assert ev_5154.source_event_id == 5154
    assert ev_5154.category == "wfp_listen"
    assert ev_5154.pid == 1357
    assert ev_5154.details["protocol"] == "udp"
    assert ev_5154.details["source_port"] == "8080"


def test_parse_wfp_xml_ignores_other_ids_and_validates_malformed() -> None:
    assert parse_wfp_xml(_wrap_wfp(4624, 1, {})) is None
    with pytest.raises(ValueError, match="malformed"):
        parse_wfp_xml("<Event><broken")
    with pytest.raises(ValueError, match="ProcessID"):
        parse_wfp_xml(_wrap_wfp(5156, 2, {"ProcessID": "not-an-int"}))


def test_disclosure_and_auditpol_parsing_and_restore_commands() -> None:
    disclosure = WFP_HIGH_VOLUME_DISCLOSURE.lower()
    assert "opt-in" in disclosure
    assert "high event volume" in disclosure
    assert "not dns hostnames" in disclosure

    disabled = parse_auditpol_csv(
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting\n"
        f"HOST1,System,Filtering Platform Connection,{WFP_SUBCATEGORY_GUID},No Auditing\n"
    )
    assert disabled.status == "disabled"
    assert disabled.success_enabled is False and disabled.failure_enabled is False
    assert build_restore_wfp_audit_command(disabled) == [
        "auditpol", "/set", f"/subcategory:{WFP_SUBCATEGORY_GUID}", "/success:disable", "/failure:disable"
    ]

    failure_only = parse_auditpol_csv(
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting\n"
        f"HOST1,System,Filtering Platform Connection,{WFP_SUBCATEGORY_GUID},Failure\n"
    )
    assert failure_only.status == "disabled"
    assert build_restore_wfp_audit_command(failure_only) == [
        "auditpol", "/set", f"/subcategory:{WFP_SUBCATEGORY_GUID}", "/success:disable", "/failure:enable"
    ]

    enabled = parse_auditpol_csv(
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting\n"
        f"HOST1,System,Filtering Platform Connection,{WFP_SUBCATEGORY_GUID},Success and Failure\n"
    )
    assert enabled.status == "enabled"
    assert enabled.success_enabled is True and enabled.failure_enabled is True


def test_enable_and_restore_wfp_audit_policy_require_opt_in_and_preserve_prior_state() -> None:
    with pytest.raises(ValueError, match="opt_in=True"):
        enable_wfp_audit_policy(opt_in=False)

    calls: list[list[str]] = []

    def fake_runner(cmd, **_kw):
        calls.append(list(cmd))
        if "/get" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting\n"
                    f"HOST1,System,Filtering Platform Connection,{WFP_SUBCATEGORY_GUID},No Auditing\n"
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    prior, err = enable_wfp_audit_policy(opt_in=True, runner=fake_runner)
    assert err is None
    assert prior.status == "disabled"
    assert calls[1] == ["auditpol", "/set", f"/subcategory:{WFP_SUBCATEGORY_GUID}", "/success:enable"]

    restore_err = restore_wfp_audit_policy(prior, runner=fake_runner)
    assert restore_err is None
    assert calls[2] == [
        "auditpol", "/set", f"/subcategory:{WFP_SUBCATEGORY_GUID}", "/success:disable", "/failure:disable"
    ]

    denied = check_wfp_audit_policy(
        runner=lambda *_a, **_kw: SimpleNamespace(returncode=5, stdout="", stderr="Error 0x00000005: Access is denied.")
    )
    assert denied.status == "unknown"
    prior_unknown, blocked_err = enable_wfp_audit_policy(
        opt_in=True,
        runner=lambda *_a, **_kw: SimpleNamespace(returncode=5, stdout="", stderr="Access is denied."),
    )
    assert prior_unknown.status == "unknown"
    assert blocked_err is not None


def test_read_wfp_events_enforces_opt_in_discloses_disabled_policy_and_ingests(tmp_path) -> None:
    def fail_if_called(*_a, **_kw):
        raise AssertionError("wevtutil/auditpol should not run when opt_in=False")

    refused = read_wfp_events(opt_in=False, runner=fail_if_called)
    assert refused.events == []
    assert "opt-in" in refused.errors[0]

    xml_5156 = _wrap_wfp(
        5156,
        600,
        {
            "ProcessID": "42",
            "Application": r"\device\harddiskvolume3\app.exe",
            "Direction": "%%14592",
            "SourceAddress": "10.0.0.2",
            "SourcePort": "443",
            "DestAddress": "10.0.0.1",
            "DestPort": "50000",
            "Protocol": "6",
        },
    )

    def runner_disabled(cmd, **_kw):
        if cmd[0] == system_tool_path("auditpol"):
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting\n"
                    f"HOST1,System,Filtering Platform Connection,{WFP_SUBCATEGORY_GUID},No Auditing\n"
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout=xml_5156, stderr="")

    result = read_wfp_events(max_events=10, opt_in=True, runner=runner_disabled)
    assert len(result.events) == 1
    assert result.audit_policy is not None and result.audit_policy.status == "disabled"
    assert any("disabled" in err for err in result.errors)

    def runner_timeout(cmd, **_kw):
        if cmd[0] == system_tool_path("auditpol"):
            return SimpleNamespace(returncode=5, stdout="", stderr="Access is denied")
        raise subprocess.TimeoutExpired(cmd, 30)

    timed_out = read_wfp_events(opt_in=True, runner=runner_timeout)
    assert timed_out.events == []
    assert "timed out" in timed_out.malformed[0]

    with SQLiteStore() as store:
        refused_report = ingest_wfp(store, opt_in=False)
        assert refused_report.inserted == 0 and refused_report.errors
        with patch("ichnos.ingest.read_wfp_events", return_value=result):
            settings = Settings(data_dir=tmp_path, downloads_root=None, enabled_sources=("filtering_platform",))
            reports = ingest_all(store, settings)
            assert reports["filtering_platform"].inserted == 1
