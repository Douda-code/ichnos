from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from ichnos.config import Settings, load_settings
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.targeted import (
    MAX_YARA_MATCHES,
    build_targeted_event,
    hash_file,
    signature_check,
    yara_scan,
)
from ichnos.tools.runner import call_tool
from ichnos.windows import system_tool_path

NOW = datetime(2026, 12, 17, 0, 30, 0, tzinfo=timezone.utc)


def test_hash_file_computes_sha256_and_validates_target(tmp_path) -> None:
    sample = tmp_path / "sample.bin"
    payload = b"ichnos-targeted-payload"
    sample.write_bytes(payload)

    res = hash_file(str(sample), now=lambda: NOW)
    expected = hashlib.sha256(payload).hexdigest()
    assert res["tool"] == "hash_file"
    assert res["tool_version"] == "1"
    assert res["input_hash"] == expected
    assert res["sha256"] == expected
    assert res["size_bytes"] == len(payload)
    assert res["analyzed_at_utc"] == "2026-12-17T00:30:00.000000Z"

    with pytest.raises(ValueError, match="regular file"):
        hash_file(str(tmp_path))
    with pytest.raises(ValueError, match="non-empty"):
        hash_file("   ")
    with pytest.raises(ValueError, match="null byte"):
        hash_file(str(sample) + "\x00")
    with pytest.raises(ValueError, match="exceeds maximum size"):
        hash_file(str(sample), max_bytes=4)
    with pytest.raises(FileNotFoundError):
        hash_file(str(tmp_path / "missing.bin"))


def test_signature_check_hashes_first_and_handles_valid_and_unavailable(tmp_path) -> None:
    sample = tmp_path / "app.exe"
    sample.write_bytes(b"MZ-stub")
    seen_env: dict[str, str] = {}

    def fake_ps(cmd, *, env, **_kw):
        seen_env.update(env)
        assert cmd[:3] == [system_tool_path("powershell.exe"), "-NoProfile", "-NonInteractive"]
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {
                    "Status": "Valid",
                    "StatusMessage": "Signature verified.",
                    "Subject": "CN=Example Signer",
                    "Issuer": "CN=Example Root",
                    "Thumbprint": "ABCD1234",
                }
            ),
            stderr="",
        )

    res = signature_check(str(sample), runner=fake_ps, now=lambda: NOW)
    assert seen_env["ICHNOS_SIG_TARGET"] == str(sample.resolve())
    assert res["input_hash"] == hashlib.sha256(b"MZ-stub").hexdigest()
    assert res["signature_status"] == "Valid"
    assert res["signer_subject"] == "CN=Example Signer"
    assert res["thumbprint"] == "ABCD1234"
    assert res["unavailable_reason"] is None

    def timeout_ps(*_a, **_kw):
        raise subprocess.TimeoutExpired(["powershell"], 15)

    timed_out = signature_check(str(sample), runner=timeout_ps, now=lambda: NOW)
    assert timed_out["signature_status"] == "unavailable"
    assert timed_out["unavailable_reason"] == "TimeoutExpired"
    assert timed_out["input_hash"] == res["input_hash"]


def test_yara_scan_validates_rules_bounds_matches_and_handles_missing_engine(tmp_path) -> None:
    sample = tmp_path / "payload.bin"
    sample.write_bytes(b"EICAR-TEST")
    rule = tmp_path / "test.yar"
    rule.write_text("rule SampleMatch { condition: true }\n", encoding="utf-8")

    with pytest.raises(ValueError, match="rule_path is required"):
        yara_scan(str(sample))
    with pytest.raises(ValueError, match="regular file"):
        yara_scan(str(sample), rule_path=str(tmp_path))

    # Python yara interface with truncation check
    fake_matches = [SimpleNamespace(rule=f"Rule_{i}", namespace="lab") for i in range(MAX_YARA_MATCHES + 5)]
    fake_py_yara = SimpleNamespace(
        __version__="4.5.0",
        compile=lambda filepath: SimpleNamespace(match=lambda filepath, timeout: fake_matches),
    )
    data, truncated = yara_scan(str(sample), rule_path=str(rule), python_yara=fake_py_yara, now=lambda: NOW)
    assert truncated is True
    assert data["match_count"] == MAX_YARA_MATCHES
    assert data["tool_version"] == "1:4.5.0"
    assert data["input_hash"] == hashlib.sha256(b"EICAR-TEST").hexdigest()

    # CLI yara fallback
    cli_res, cli_trunc = yara_scan(
        str(sample),
        rule_path=str(rule),
        runner=lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout="SampleMatch payload.bin\n", stderr=""),
        now=lambda: NOW,
    )
    assert cli_trunc is False
    assert cli_res["matches"] == [{"rule": "SampleMatch", "namespace": "default"}]

    def no_engine(*_a, **_kw):
        raise FileNotFoundError("yara")

    with pytest.raises(RuntimeError, match="not installed"):
        yara_scan(str(sample), rule_path=str(rule), runner=no_engine)


def test_l1_scan_download_tags_and_l2_tools_enforce_permissions_and_record_events(tmp_path, monkeypatch) -> None:
    downloads = tmp_path / "Downloads"
    downloads.mkdir()
    sample = downloads / "installer.exe"
    sample.write_bytes(b"binary-content")
    rule = tmp_path / "rules.yar"
    rule.write_text("rule MatchOne { condition: true }\n", encoding="utf-8")

    # Seed a deterministic download tag result so test runs cleanly on all filesystems.
    tag_event = build_targeted_event(hash_file(str(sample), now=lambda: NOW))
    assert tag_event.source == "targeted_analysis"
    assert tag_event.category == "tool_analysis"
    assert tag_event.raw == ""

    config_path = tmp_path / "config.toml"
    config_path.write_text('yara_rules_path = "rules.yar"\n', encoding="utf-8")
    loaded = load_settings(config_path)
    assert loaded.yara_rules_path == rule.resolve()

    config_bad = tmp_path / "bad.toml"
    config_bad.write_text("yara_rules_path = 123\n", encoding="utf-8")
    warned = load_settings(config_bad)
    assert warned.yara_rules_path is None
    assert any("yara_rules_path" in w for w in warned.warnings)

    monkeypatch.setattr(
        "ichnos.tools.registry.signature_check",
        lambda path: {
            "tool": "signature_check",
            "tool_version": "1",
            "analyzed_at_utc": "2026-12-17T00:30:00.000000Z",
            "target_file": path,
            "file_name": "installer.exe",
            "size_bytes": 14,
            "input_hash": hashlib.sha256(b"binary-content").hexdigest(),
            "signature_status": "NotSigned",
            "unavailable_reason": None,
        },
    )
    monkeypatch.setattr(
        "ichnos.tools.registry.yara_scan",
        lambda path, rule_path=None: (
            {
                "tool": "yara_scan",
                "tool_version": "1:test",
                "analyzed_at_utc": "2026-12-17T00:30:00.000000Z",
                "target_file": path,
                "file_name": "installer.exe",
                "size_bytes": 14,
                "input_hash": hashlib.sha256(b"binary-content").hexdigest(),
                "rule_file": rule_path,
                "matches": [{"rule": "MatchOne", "namespace": "default"}],
                "match_count": 1,
            },
            False,
        ),
    )

    with SQLiteStore() as store:
        s0 = Settings(data_dir=tmp_path, downloads_root=downloads, granted_level=0)
        s1 = Settings(data_dir=tmp_path, downloads_root=downloads, granted_level=1, yara_rules_path=rule)
        s2 = Settings(data_dir=tmp_path, downloads_root=downloads, granted_level=2, yara_rules_path=rule)
        s1_no_dl = Settings(data_dir=tmp_path, downloads_root=None, granted_level=1)

        # Denied below required level
        assert call_tool(store, s0, "scan_download_tags", {}).error == "needs permission level 1"
        for l2_tool in ("hash_file", "signature_check", "yara_scan"):
            denied = call_tool(store, s1, l2_tool, {"path": str(sample)})
            assert not denied.ok and denied.error == "needs permission level 2"

        # Allowed L1 scan_download_tags (both configured and missing downloads_root)
        no_dl = call_tool(store, s1_no_dl, "scan_download_tags", {})
        assert not no_dl.ok and no_dl.error == "ValueError"
        dl_res = call_tool(store, s1, "scan_download_tags", {"limit": 10})
        assert dl_res.ok and dl_res.data["scanned"] == 1

        # Allowed L2 tools record tool_analysis events and maintain hash-chain integrity
        h_res = call_tool(store, s2, "hash_file", {"path": str(sample)})
        sig_res = call_tool(store, s2, "signature_check", {"path": str(sample)})
        yara_res = call_tool(store, s2, "yara_scan", {"path": str(sample)})
        assert h_res.ok and h_res.data["sha256"] == hashlib.sha256(b"binary-content").hexdigest()
        assert sig_res.ok and sig_res.data["signature_status"] == "NotSigned"
        assert yara_res.ok and yara_res.data["match_count"] == 1

        recorded = store.events_for_source("targeted_analysis")
        assert {ev.details["tool_name"] for ev in recorded} == {"hash_file", "signature_check", "yara_scan"}
        assert store.verify_integrity().ok is True
        assert store.audit_list(20)[0]["result_count"] == 1
