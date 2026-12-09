from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ichnos.schema.event import Event


def test_event_requires_utc_timestamp() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        Event(
            event_id="naive",
            timestamp=datetime(2026, 11, 1, 12, 0, 0),
            host="PC1",
            source="sysmon",
            source_event_id=1,
            category="process_create",
        )

    plus_one = timezone(timedelta(hours=1))
    with pytest.raises(ValueError, match="UTC"):
        Event(
            event_id="offset",
            timestamp=datetime(2026, 11, 1, 12, 0, 0, tzinfo=plus_one),
            host="PC1",
            source="sysmon",
            source_event_id=1,
            category="process_create",
        )


def test_event_copies_details_dict_on_creation() -> None:
    payload = {"key": "original"}
    event = Event(
        event_id="copy",
        timestamp=datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc),
        host="PC1",
        source="sysmon",
        source_event_id=1,
        category="process_create",
        details=payload,
    )
    payload["key"] = "mutated"
    assert event.details == {"key": "original"}
