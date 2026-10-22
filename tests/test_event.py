from datetime import datetime, timezone
from src.ichnos.schema.event import Event

ts = datetime.now(timezone.utc)
print(ts.tzinfo)         # should show UTC
print(ts.utcoffset())    # should show 0:00:00

e = Event(
    event_id="1",
    timestamp=datetime.now(timezone.utc),
    host="PC1",
    source="sysmon",
    source_event_id=1,
    category="process_create",
)

print(e)