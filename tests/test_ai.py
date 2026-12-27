from __future__ import annotations

import socket
from datetime import datetime, timedelta, timezone

import pytest

from ichnos.ai import (
    AIContext,
    AIResponse,
    AIToolRequest,
    ProviderUnavailable,
    StaticTestProvider,
    UnavailableProvider,
    ask,
    build_ai_context,
    execute_read_only_plan,
    verify_answer,
)
from ichnos.cli import _parser, main
from ichnos.config import Settings
from ichnos.coverage import coverage_for_window
from ichnos.findings.facts import build_evidence_facts
from ichnos.findings.models import Finding
from ichnos.query.api import Query
from ichnos.schema.event import Event
from ichnos.store.sqlite_store import SQLiteStore

NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)


def _event(event_id: str = "evt-1") -> Event:
    return Event(
        event_id=event_id,
        timestamp=NOW,
        host="host",
        source="sysmon",
        source_event_id=1,
        category="process_create",
        command_line=r"tool.exe --password=sensitive C:\Users\alice\secret.txt",
        image=r"C:\Users\alice\tool.exe",
        details={"target_file": r"C:\Users\alice\secret.txt"},
        raw="<Event>raw-secret</Event>",
    )


def _context(store: SQLiteStore, event: Event | None = None, *, finding_count: int = 1) -> AIContext:
    events = [event] if event else []
    findings = [
        Finding(
            rule_id="test_rule",
            claim=r"Observed C:\Users\alice\secret.txt password=supersecret",
            evidence=(event.event_id,) if event else (),
            strength="weak",
            benign_alternatives=(),
            required_sources=("sysmon",),
            coverage_status="partial",
            needed_followup="",
        )
        for _ in range(finding_count)
    ]
    return build_ai_context(
        events,
        findings,
        build_evidence_facts(events),
        coverage_for_window(Query(store), NOW - timedelta(minutes=5), NOW + timedelta(minutes=5)),
    )


def test_context_is_bounded_redacted_and_contains_only_typed_fact_values() -> None:
    with SQLiteStore() as store:
        event = _event()
        context = _context(store, event, finding_count=2_000)
        serialized = context.to_json()
        single_item_context = _context(store, event)

        assert len(serialized) <= context.budget_chars == 12_000
        assert context.used_chars == len(serialized)
        assert context.omitted["findings"] > 0
        assert "evt-1" in serialized
        assert '"subject_type":"process"' in single_item_context.to_json()
        for private_value in (
            "raw-secret",
            "<Event>",
            "C:\\Users\\alice",
            "supersecret",
            "sensitive",
            "secret.txt",
            "tool.exe",
        ):
            assert private_value not in serialized


def test_context_omits_provenance_ids_that_look_like_secrets() -> None:
    with SQLiteStore() as store:
        context = _context(store, _event("password:supersecret"))

        assert context.event_ids == ()
        assert context.omitted["event_ids"] == 1
        assert "supersecret" not in context.to_json()


def test_provider_is_replaceable_and_verified_citations_are_returned() -> None:
    with SQLiteStore() as store:
        event = _event()
        store.add(event)
        context = _context(store, event)
        provider = StaticTestProvider(AIResponse("Recorded activity is documented [event:evt-1]."))

        answer = ask("Summarize C:\\Users\\alice\\secret.txt", context, provider, store)

        assert answer.verified
        assert answer.citations == ("evt-1",)
        assert len(provider.requests) == 1
        assert "C:\\Users\\alice" not in provider.requests[0].question
        assert provider.requests[0].context is context


def test_provider_tool_requests_are_not_executed_implicitly() -> None:
    with SQLiteStore() as store:
        event = _event()
        store.add(event)
        provider = StaticTestProvider(AIResponse(
            "Recorded activity [event:evt-1].",
            tool_calls=(AIToolRequest("end_process", {"pid": 42}),),
        ))

        answer = ask("question", _context(store, event), provider, store)

        assert answer.verified
        assert store.audit_list(limit=10) == []


@pytest.mark.parametrize(
    ("text", "context_ids"),
    [
        ("No citation.", ("evt-1",)),
        ("Bad [event:]", ("evt-1",)),
        ("Unsupported [event:ghost].", ("evt-1",)),
        ("Bad [event:evt-1", ("evt-1",)),
        ("Malformed [event:two words].", ("evt-1",)),
    ],
)
def test_invalid_or_unverifiable_citations_fail_closed(text: str, context_ids: tuple[str, ...]) -> None:
    with SQLiteStore() as store:
        event = _event()
        store.add(event)
        context = AIContext((), (), (), context_ids, {}, 12_000, 0)

        result = verify_answer(AIResponse(text), context, store)

        assert not result.verified
        assert result.answer.startswith("Insufficient evidence:")


def test_context_citation_must_also_exist_in_database() -> None:
    with SQLiteStore() as store:
        context = AIContext((), (), (), ("ghost",), {}, 12_000, 0)

        result = verify_answer(AIResponse("Claim [event:ghost]."), context, store)

        assert not result.verified
        assert result.reason == "citation verification failed"


def test_unavailable_default_provider_never_falls_back() -> None:
    with SQLiteStore() as store:
        with pytest.raises(ProviderUnavailable, match="unavailable or unconfigured"):
            ask("question", _context(store), UnavailableProvider(), store)


def test_tool_plans_enforce_allowlist_validation_step_budget_and_audit() -> None:
    with SQLiteStore() as store:
        event = _event()
        store.add(event)
        settings = Settings(granted_level=0)
        start = NOW - timedelta(minutes=1)
        end = NOW + timedelta(minutes=1)
        plan = [
            AIToolRequest("events_in_window", {"start": start, "end": end}),
            AIToolRequest("coverage", {"start": start}),
            AIToolRequest("end_process", {"pid": 42}),
            AIToolRequest("coverage", {"start": start, "end": end}),
        ]

        results = execute_read_only_plan(store, settings, plan, max_steps=3)

        assert len(results) == 4
        assert results[0].ok and results[0].data["event_ids"] == ["evt-1"]
        assert "C:\\Users\\alice" not in str(results[0].data)
        assert "tool.exe" not in str(results[0].data)
        assert not results[1].ok and "missing required parameter" in results[1].error
        assert "allowlist" in results[2].error
        assert "step budget" in results[3].error
        audit = store.audit_list(limit=10)
        assert len(audit) == 4
        assert all(item["caller"] == "ai_plan" for item in audit)
        assert all(not item["ok"] for item in audit if item["tool"] != "events_in_window")


def test_tool_results_are_redacted_and_size_limited() -> None:
    with SQLiteStore() as store:
        long_events = [_event("e" * 90 + str(index)) for index in range(200)]
        store.add_many(long_events)
        result = execute_read_only_plan(
            store,
            Settings(granted_level=0),
            [AIToolRequest(
                "events_in_window",
                {"start": NOW - timedelta(minutes=1), "end": NOW + timedelta(minutes=1)},
            )],
        )[0]

        assert result.ok and result.truncated
        assert result.data == {
            "omitted": True,
            "reason": "result exceeds AI tool result size limit",
        }


def test_cli_ask_is_explicit_and_provider_unavailable_without_network(tmp_path, monkeypatch, capsys) -> None:
    network_calls: list[object] = []

    def forbidden_network(*args, **kwargs):
        network_calls.append(args)
        raise AssertionError("network must not be used")

    monkeypatch.setattr(socket, "create_connection", forbidden_network)
    db_path = tmp_path / "ask.db"

    assert main(["ask", "question", "--db", str(db_path)]) == 2
    assert not db_path.exists()
    assert "No evidence was read or sent" in capsys.readouterr().err
    assert main(["ask", "question", "--allow-ai", "--db", str(db_path)]) == 2
    output = capsys.readouterr().err
    assert "provider unavailable/unconfigured" in output
    assert network_calls == []
    assert "ask" in _parser().format_help()
