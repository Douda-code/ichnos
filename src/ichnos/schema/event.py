from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

@dataclass(frozen=True)
class Event:

    # -- Required fields
    event_id: str
    timestamp: datetime
    host: str
    source: str
    source_event_id: int
    category: str

    # -- Optional fields
    process_guid: str | None = None
    pid: int | None = None
    image: str | None = None
    command_line: str | None = None
    user: str | None = None
    parent_guid: str | None = None
    parent_image: str | None = None
    file_hash: str | None = None

    details: dict = field(default_factory=dict)

    raw: str = ""

    def __post_init__(self) -> None:

        if self.timestamp.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        if self.timestamp.utcoffset() != timedelta(0):
            raise ValueError("timestamp must be in UTC timezone")
        # Copy the outer dict so post-creation mutations on the caller's dict do not alter the Event.
        object.__setattr__(self, "details", dict(self.details))