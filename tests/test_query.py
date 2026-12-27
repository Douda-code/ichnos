from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ichnos.query import Query
from ichnos.schema.event import Event
from ichnos.store import SQLiteStore


def _ts(micro: int = 0) -> datetime:
    return datetime(2026, 1, 1, 12, 0, 0, micro, tzinfo=timezone.utc)


def _pc(
    event_id: str,
    guid: str,
    ts: datetime,
    parent_guid: str | None = None,
    **kwargs: object,
) -> Event:
    return Event(
        event_id=event_id,
        timestamp=ts,
        host="h",
        source="sysmon",
        source_event_id=1,
        category="process_create",
        process_guid=guid,
        parent_guid=parent_guid,
        **kwargs,  # type: ignore[arg-type]
    )


def test_ancestors_parent_then_grandparent() -> None:
    gp = _pc("gp", "{gp}", _ts(0))
    parent = _pc("p", "{p}", _ts(1), parent_guid="{gp}")
    child = _pc("c", "{c}", _ts(2), parent_guid="{p}")
    with SQLiteStore() as store:
        store.add_many([gp, parent, child])
        chain = Query(store).ancestors("{c}")
    assert [e.event_id for e in chain] == ["p", "gp"]


def test_ancestors_stops_on_cycle() -> None:
    a = _pc("a", "{a}", _ts(0), parent_guid="{b}")
    b = _pc("b", "{b}", _ts(1), parent_guid="{a}")
    with SQLiteStore() as store:
        store.add_many([a, b])
        chain = Query(store).ancestors("{a}")
    assert [e.event_id for e in chain] == ["b"]


def test_ancestors_stops_when_parent_create_missing() -> None:
    child = _pc("c", "{c}", _ts(0), parent_guid="{missing}")
    with SQLiteStore() as store:
        store.add(child)
        assert Query(store).ancestors("{c}") == []


def test_process_tree_three_levels_two_children() -> None:
    root = _pc("root", "{r}", _ts(0))
    c1 = _pc("c1", "{c1}", _ts(1), parent_guid="{r}")
    c2 = _pc("c2", "{c2}", _ts(2), parent_guid="{r}")
    g1 = _pc("g1", "{g1}", _ts(3), parent_guid="{c1}")
    with SQLiteStore() as store:
        store.add_many([root, c1, c2, g1])
        tree = Query(store).process_tree("{r}")
    assert tree is not None
    assert tree.event.event_id == "root"
    assert len(tree.children) == 2
    by_id = {n.event.event_id: n for n in tree.children}
    assert set(by_id) == {"c1", "c2"}
    assert len(by_id["c1"].children) == 1
    assert by_id["c1"].children[0].event.event_id == "g1"
    assert by_id["c2"].children == ()


def test_process_tree_respects_max_depth_and_max_nodes() -> None:
    root = _pc("root", "{r}", _ts(0))
    a = _pc("a", "{a}", _ts(1), parent_guid="{r}")
    b = _pc("b", "{b}", _ts(2), parent_guid="{r}")
    c = _pc("c", "{c}", _ts(3), parent_guid="{a}")
    with SQLiteStore() as store:
        store.add_many([root, a, b, c])
        shallow = Query(store).process_tree("{r}", max_depth=1, max_nodes=500)
        narrow = Query(store).process_tree("{r}", max_depth=10, max_nodes=1)
    assert shallow is not None
    assert shallow.children == ()
    assert narrow is not None
    assert narrow.event.event_id == "root"
    assert narrow.children == ()


def test_process_tree_unknown_guid_returns_none() -> None:
    with SQLiteStore() as store:
        assert Query(store).process_tree("{nope}") is None


def test_events_for_process_time_ordered_and_scoped() -> None:
    e1 = _pc("e1", "{x}", _ts(2))
    e2 = Event(
        event_id="e2",
        timestamp=_ts(1),
        host="h",
        source="sysmon",
        source_event_id=2,
        category="network",
        process_guid="{x}",
    )
    other = _pc("other", "{y}", _ts(0))
    with SQLiteStore() as store:
        store.add_many([e1, e2, other])
        got = Query(store).events_for_process("{x}")
    assert [e.event_id for e in got] == ["e2", "e1"]


def test_process_end_returns_earliest_termination_for_guid_only() -> None:
    created = _pc("created", "{target}", _ts(0))
    later_end = Event(
        event_id="end-later",
        timestamp=_ts(3),
        host="h",
        source="sysmon",
        source_event_id=5,
        category="process_terminate",
        process_guid="{target}",
    )
    first_end = Event(
        event_id="end-first",
        timestamp=_ts(2),
        host="h",
        source="sysmon",
        source_event_id=5,
        category="process_terminate",
        process_guid="{target}",
    )
    other_end = Event(
        event_id="end-other",
        timestamp=_ts(1),
        host="h",
        source="sysmon",
        source_event_id=5,
        category="process_terminate",
        process_guid="{other}",
    )
    with SQLiteStore() as store:
        store.add_many([created, later_end, first_end, other_end])
        query = Query(store)
        assert query.process_end("{target}") == first_end
        assert query.process_end("{other}") == other_end
        assert query.process_end("{created-only}") is None


def test_process_for_log_clear_matches_nearest_prior_pid_start() -> None:
    clear = Event(
        event_id="clear",
        timestamp=_ts(120),
        host="h",
        source="windows_eventlog",
        source_event_id=1102,
        category="log_cleared",
        details={"client_pid": "4321", "client_process_start_key": "opaque-key"},
    )
    older = _pc("older", "{old}", _ts(1), pid=4321)
    nearest = _pc("nearest", "{near}", _ts(119), pid=4321)
    after = _pc("after", "{after}", _ts(121), pid=4321)
    outside_window = _pc("outside", "{outside}", _ts(0) - timedelta(seconds=1), pid=4321)
    other_pid = _pc("other-pid", "{other}", _ts(118), pid=9999)

    with SQLiteStore() as store:
        store.add_many([clear, older, nearest, after, outside_window, other_pid])
        assert Query(store).process_for_log_clear(clear, before_seconds=120) == nearest


def test_process_for_log_clear_rejects_bad_pid_and_wrong_category() -> None:
    clear = Event(
        event_id="clear-bad-pid",
        timestamp=_ts(10),
        host="h",
        source="windows_eventlog",
        source_event_id=104,
        category="log_cleared",
        details={"client_pid": "not-an-integer"},
    )
    process = _pc("pid", "{p}", _ts(9), pid=123)
    wrong_category = _pc("not-clear", "{p}", _ts(10))
    with SQLiteStore() as store:
        store.add_many([clear, process])
        query = Query(store)
        assert query.process_for_log_clear(clear) is None
        with pytest.raises(ValueError, match="log_cleared"):
            query.process_for_log_clear(wrong_category)


def test_events_for_file_program_and_destination_pivots() -> None:
    hash_val = "a" * 64
    proc = _pc("proc", "{p1}", _ts(0), image=r"C:\Users\u\Downloads\7z.exe", file_hash=hash_val)
    tag = Event(
        event_id="tag",
        timestamp=_ts(1),
        host="h",
        source="zone_identifier",
        source_event_id=0,
        category="download_tag",
        details={"target_file": r"C:\Users\u\Downloads\7z.exe"},
    )
    sys_net = Event(
        event_id="sys-net",
        timestamp=_ts(2),
        host="h",
        source="sysmon",
        source_event_id=3,
        category="network_connect",
        image=r"C:\Program Files\Browser\browser.exe",
        details={"DestinationIp": "203.0.113.5", "DestinationPort": "443"},
    )
    wfp_net = Event(
        event_id="wfp-net",
        timestamp=_ts(3),
        host="h",
        source="windows_wfp",
        source_event_id=5156,
        category="wfp_connection",
        image=r"\device\harddiskvolume3\program files\browser\browser.exe",
        details={"dest_address": "203.0.113.5", "dest_port": "443"},
    )
    unk_net = Event(
        event_id="unk-net",
        timestamp=_ts(4),
        host="h",
        source="sysmon",
        source_event_id=3,
        category="network_connect",
        image="<unknown process>",
        details={"DestinationIp": "198.51.100.1", "DestinationPort": "80"},
    )

    with SQLiteStore() as store:
        store.add_many([proc, tag, sys_net, wfp_net, unk_net])
        query = Query(store)

        by_path = query.events_for_file(path=r"C:\Users\u\Downloads\7z.exe")
        assert [ev.event_id for ev in by_path] == ["proc", "tag"]
        by_name = query.events_for_file(path="7z.exe")
        assert [ev.event_id for ev in by_name] == ["proc", "tag"]
        by_hash = query.events_for_file(file_hash=hash_val.upper())
        assert [ev.event_id for ev in by_hash] == ["proc"]

        by_prog = query.events_for_program("browser.exe", _ts(0), _ts(10))
        assert [ev.event_id for ev in by_prog] == ["sys-net", "wfp-net"]
        assert query.events_for_program("<unknown process>", _ts(0), _ts(10)) == []

        by_dest = query.events_for_destination(destination="203.0.113.5", port=443, start=_ts(0), end=_ts(10))
        assert [ev.event_id for ev in by_dest] == ["sys-net", "wfp-net"]

        with pytest.raises(ValueError):
            query.events_for_file()
        with pytest.raises(ValueError):
            query.events_for_destination(start=_ts(0), end=_ts(10))


def test_source_file_process_pid_and_user_pivots_preserve_source_and_window_semantics() -> None:
    first = _pc("first", "{shared}", _ts(0), pid=4242, user="Alice")
    second = Event(
        event_id="second",
        timestamp=_ts(1),
        host="h",
        source="windows_security",
        source_event_id=4688,
        category="security_process_create",
        pid=4242,
        user="Alice",
        image=r"C:\Tools\tool.exe",
    )
    boundary = Event(
        event_id="boundary",
        timestamp=_ts(2),
        host="h",
        source="sysmon",
        source_event_id=3,
        category="network_connect",
        pid=4242,
        user="alice",
        image=r"C:\Tools\tool.exe",
    )
    with SQLiteStore() as store:
        store.add_many([first, second, boundary])
        query = Query(store)
        assert [event.event_id for event in query.events_for_source("sysmon", _ts(0), _ts(2))] == [
            "first",
        ]
        assert [event.event_id for event in query.events_for_process("{shared}", source="sysmon")] == [
            "first",
        ]
        assert [event.event_id for event in query.events_for_pid(4242, _ts(0), _ts(2))] == [
            "first",
            "second",
        ]
        assert [event.event_id for event in query.events_for_pid(
            4242, _ts(0), _ts(2), source="windows_security",
        )] == ["second"]
        assert [event.event_id for event in query.events_for_pid_near(
            4242, _ts(1), window_seconds=0.000001,
        )] == ["first", "second"]
        assert [event.event_id for event in query.events_for_user("Alice", _ts(0), _ts(2))] == [
            "first",
            "second",
        ]
        assert query.events_for_user("alice", _ts(0), _ts(2)) == []
        assert query.events_for_user("alice", _ts(0), _ts(3)) == [boundary]
        assert [event.event_id for event in query.events_for_file(
            path="tool.exe", start=_ts(0), end=_ts(2), source="windows_security",
        )] == ["second"]
        assert [event.event_id for event in query.events_for_program(
            "tool.exe", _ts(0), _ts(3), source="windows_security",
        )] == ["second"]

        with pytest.raises(ValueError, match="pid"):
            query.events_for_pid(True, _ts(0), _ts(3))
        with pytest.raises(ValueError, match="user"):
            query.events_for_user("  ", _ts(0), _ts(3))
        with pytest.raises(ValueError, match="window_seconds"):
            query.events_for_pid_near(4242, _ts(1), window_seconds=0)


def test_log_clear_pid_tie_with_conflicting_process_guids_is_not_attributed() -> None:
    clear = Event(
        event_id="clear-tie",
        timestamp=_ts(10),
        host="h",
        source="windows_eventlog",
        source_event_id=1102,
        category="log_cleared",
        details={"client_pid": "4242"},
    )
    first = _pc("first-instance", "{first}", _ts(9), pid=4242)
    second = _pc("second-instance", "{second}", _ts(9), pid=4242)
    with SQLiteStore() as store:
        store.add_many([clear, first, second])
        assert Query(store).process_for_log_clear(clear) is None
