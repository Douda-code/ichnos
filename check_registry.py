from datetime import datetime, timedelta, timezone

from ichnos.ingest import ingest_sysmon
from ichnos.query.api import Query
from ichnos.store import SQLiteStore

with SQLiteStore("ichnos-dev.db") as store:
    print(ingest_sysmon(store, max_events=5000))
    q = Query(store)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=2)
    for cat in ("registry_set", "registry_change"):
        for e in q.events_in_window(start, end, cat):
            d = e.details
            if "run" in d.get("target_object", "").lower() or "7-zip" in d.get("target_object", "").lower():
                print(e.timestamp, d.get("event_type"), e.image)
                print("   ", d.get("target_object"))
                print("   ", d.get("value_data", ""), "|", d.get("rule_name"))