from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ichnos.query.api import DetectionChain, Query
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore


def _ts(offset_seconds: int = 0) -> datetime:
    base = datetime(2026, 10, 25, 21, 52, 10, tzinfo=timezone.utc)
    return base + timedelta(seconds=offset_seconds)


def _defender_event(
    event_id: str,
    *,
    category: str,
    source_event_id: int,
    detection_id: str,
    threat_id: str,
    pid: int | None = None,
    process_start_utc: str | None = None,
    details: dict | None = None,
    ts: datetime | None = None,
) -> Event:
    event_ts = ts or _ts()
    data = {
        "detection_id": detection_id,
        "threat_id": threat_id,
    }
    if details:
        data.update(details)
    if pid is not None:
        data["pid"] = pid
    if process_start_utc is not None:
        data["process_start_utc"] = process_start_utc
    return Event(
        event_id=event_id,
        timestamp=event_ts,
        host="HOST1",
        source="defender",
        source_event_id=source_event_id,
        category=category,
        pid=pid,
        details=data,
        raw=f"<Event>{event_id}</Event>",
    )


def _sysmon_process(event_id: str, *, pid: int, ts: datetime, guid: str) -> Event:
    return Event(
        event_id=event_id,
        timestamp=ts,
        host="HOST1",
        source="sysmon",
        source_event_id=1,
        category="process_create",
        process_guid=guid,
        pid=pid,
        image="cmd.exe",
        raw=f"<Event>{event_id}</Event>",
    )


def _sensor_health(ts: datetime) -> Event:
    return Event(
        event_id=f"sensor-{ts.isoformat()}",
        timestamp=ts,
        host="HOST1",
        source="sysmon",
        source_event_id=255,
        category="sensor_health",
        raw="<Event>sensor</Event>",
    )


def _config_change(*, threat_id: str, new_value: str, ts: datetime, record_id: str) -> Event:
    return Event(
        event_id=f"guard-{record_id}",
        timestamp=ts,
        host="HOST1",
        source="defender",
        source_event_id=5007,
        category="defender_config_change",
        details={"new_value": new_value, "setting": new_value},
        raw=f"<Event>{record_id}</Event>",
    )


def test_process_for_detection_matches_pid_and_start_time() -> None:
    detection = _defender_event(
        "d1",
        category="defender_detection",
        source_event_id=1116,
        detection_id="abc",
        threat_id="17463",
        pid=1234,
        process_start_utc="2026-10-25T21:52:12.503Z",
    )
    target = _sysmon_process("p1", pid=1234, ts=datetime(2026, 10, 25, 21, 52, 12, 503000, tzinfo=timezone.utc), guid="{p1}")
    wrong_pid = _sysmon_process("p2", pid=9999, ts=datetime(2026, 10, 25, 21, 52, 12, 503000, tzinfo=timezone.utc), guid="{p2}")
    with SQLiteStore() as store:
        store.add_many([target, wrong_pid])
        assert Query(store).process_for_detection(detection) == target


def test_process_for_detection_rejects_same_pid_but_wrong_start_time() -> None:
    detection = _defender_event(
        "d2",
        category="defender_detection",
        source_event_id=1116,
        detection_id="abc",
        threat_id="17463",
        pid=1234,
        process_start_utc="2026-10-25T21:52:12.503Z",
    )
    stale = _sysmon_process("p3", pid=1234, ts=datetime(2026, 10, 25, 21, 53, 12, 503000, tzinfo=timezone.utc), guid="{p3}")
    with SQLiteStore() as store:
        store.add(stale)
        assert Query(store).process_for_detection(detection) is None


def test_process_for_detection_returns_closest_match_in_tolerance() -> None:
    detection = _defender_event(
        "d3",
        category="defender_detection",
        source_event_id=1116,
        detection_id="abc",
        threat_id="17463",
        pid=1234,
        process_start_utc="2026-10-25T21:52:12.500Z",
    )
    first = _sysmon_process("p4", pid=1234, ts=datetime(2026, 10, 25, 21, 52, 10, 500000, tzinfo=timezone.utc), guid="{p4}")
    second = _sysmon_process("p5", pid=1234, ts=datetime(2026, 10, 25, 21, 52, 12, 600000, tzinfo=timezone.utc), guid="{p5}")
    with SQLiteStore() as store:
        store.add_many([first, second])
        got = Query(store).process_for_detection(detection, tolerance_seconds=10)
        assert got == second


def test_process_for_detection_rejects_equally_close_distinct_instances() -> None:
    detection = _defender_event(
        "ambiguous-detection",
        category="defender_detection",
        source_event_id=1116,
        detection_id="ambiguous",
        threat_id="17463",
        pid=1234,
        process_start_utc="2026-10-25T21:52:12.503Z",
    )
    first = _sysmon_process(
        "ambiguous-process-a",
        pid=1234,
        ts=datetime(2026, 10, 25, 21, 52, 12, 500000, tzinfo=timezone.utc),
        guid="{instance-a}",
    )
    second = _sysmon_process(
        "ambiguous-process-b",
        pid=1234,
        ts=datetime(2026, 10, 25, 21, 52, 12, 506000, tzinfo=timezone.utc),
        guid="{instance-b}",
    )
    with SQLiteStore() as store:
        store.add_many([first, second])
        assert Query(store).process_for_detection(detection) is None


def test_process_for_detection_returns_none_for_malformed_or_missing_start_time() -> None:
    detection_missing = _defender_event(
        "d4",
        category="defender_detection",
        source_event_id=1116,
        detection_id="abc",
        threat_id="17463",
        pid=1234,
    )
    detection_bad = _defender_event(
        "d5",
        category="defender_detection",
        source_event_id=1116,
        detection_id="abc",
        threat_id="17463",
        pid=1234,
        process_start_utc="not-a-time",
    )
    with SQLiteStore() as store:
        assert Query(store).process_for_detection(detection_missing) is None
        assert Query(store).process_for_detection(detection_bad) is None


def test_detection_chain_returns_sibling_action_event() -> None:
    detection = _defender_event(
        "d6",
        category="defender_detection",
        source_event_id=1116,
        detection_id="thr-17463",
        threat_id="17463",
        pid=100,
        process_start_utc="2026-10-25T21:52:12.503Z",
        ts=_ts(0),
    )
    action = _defender_event(
        "d7",
        category="defender_action",
        source_event_id=1117,
        detection_id="thr-17463",
        threat_id="17463",
        pid=100,
        process_start_utc="2026-10-25T21:52:12.503Z",
        ts=_ts(10),
    )
    sysproc = _sysmon_process("p6", pid=100, ts=datetime(2026, 10, 25, 21, 52, 12, 503000, tzinfo=timezone.utc), guid="{p6}")
    with SQLiteStore() as store:
        store.add_many([detection, action, sysproc])
        chain = Query(store).detection_chain(detection)
    assert len(chain.detection_events) == 2
    assert [e.source_event_id for e in chain.detection_events] == [1116, 1117]
    assert chain.process == sysproc


def test_detection_chain_uses_first_sibling_with_process_identity() -> None:
    first = _defender_event(
        "multi-first", category="defender_detection", source_event_id=1116,
        detection_id="multi", threat_id="1", ts=_ts(0),
        details={"file_path": r"C:\Downloads\eicar.com"},
    )
    second = _defender_event(
        "multi-second", category="defender_detection", source_event_id=1116,
        detection_id="multi", threat_id="1", pid=4321,
        process_start_utc="2026-10-25T21:52:10.000Z", ts=_ts(1),
        details={"source_url": "https://example.test/eicar.com"},
    )
    sysproc = _sysmon_process("multi-process", pid=4321, ts=_ts(0), guid="{multi}")
    with SQLiteStore() as store:
        store.add_many([first, second, sysproc])
        chain = Query(store).detection_chain(first)

    assert chain.process == sysproc
    assert [event.event_id for event in chain.detection_events] == ["multi-first", "multi-second"]


def test_detection_chain_finds_matching_config_change_and_ignores_others() -> None:
    detection = _defender_event(
        "d8",
        category="defender_detection",
        source_event_id=1116,
        detection_id="thr-17463",
        threat_id="17463",
        pid=200,
        process_start_utc="2026-10-25T21:52:12.503Z",
        ts=_ts(0),
    )
    action = _defender_event(
        "d9",
        category="defender_action",
        source_event_id=1117,
        detection_id="thr-17463",
        threat_id="17463",
        pid=200,
        process_start_utc="2026-10-25T21:52:12.503Z",
        ts=_ts(5),
    )
    wrong_threat = _config_change(threat_id="9999", new_value=r"ThreatIDDefaultAction\9999 = 0x7", ts=_ts(20), record_id="a")
    good = _config_change(threat_id="17463", new_value=r"ThreatIDDefaultAction\17463 = 0x6", ts=_ts(25), record_id="b")
    out_of_window = _config_change(threat_id="17463", new_value=r"ThreatIDDefaultAction\17463 = 0x5", ts=_ts(500), record_id="c")
    with SQLiteStore() as store:
        store.add_many([detection, action, wrong_threat, good, out_of_window])
        chain = Query(store).detection_chain(detection, after_seconds=60)
    assert len(chain.config_changes) == 1
    assert chain.config_changes[0].event_id == good.event_id


def test_detection_chain_caveats_for_missing_process_sensor_health_and_config() -> None:
    detection = _defender_event(
        "d10",
        category="defender_detection",
        source_event_id=1116,
        detection_id="thr-17463",
        threat_id="17463",
        pid=300,
        process_start_utc="2026-10-25T21:52:12.503Z",
        ts=_ts(0),
    )
    action = _defender_event(
        "d11",
        category="defender_action",
        source_event_id=1117,
        detection_id="thr-17463",
        threat_id="17463",
        pid=300,
        process_start_utc="2026-10-25T21:52:12.503Z",
        ts=_ts(4),
    )
    with SQLiteStore() as store:
        store.add_many([
            detection,
            action,
            _sensor_health(_ts(-30)),
            _config_change(threat_id="17463", new_value=r"ThreatIDDefaultAction\17463 = 0x2", ts=_ts(12), record_id="e"),
        ])
        chain = Query(store).detection_chain(detection)
    assert any("No Sysmon process matched this detection" in msg for msg in chain.caveats)
    assert any("dropped events near this time" in msg for msg in chain.caveats)
    assert any("who changed it is unknown" in msg for msg in chain.caveats)


def test_detection_chain_rejects_non_defender_event() -> None:
    bad = Event(
        event_id="bad",
        timestamp=_ts(),
        host="HOST1",
        source="sysmon",
        source_event_id=1,
        category="process_create",
        raw="<Event>bad</Event>",
    )
    with SQLiteStore() as store:
        with pytest.raises(ValueError):
            Query(store).detection_chain(bad)
