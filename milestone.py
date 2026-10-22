from datetime import datetime, timedelta, timezone

from ichnos.ingest import ingest_sysmon
from ichnos.query.api import Query
from ichnos.store import SQLiteStore


def show(node, depth=0):
    print("  " * depth + (node.event.image or "?"))
    for child in node.children:
        show(child, depth + 1)


with SQLiteStore("ichnos-dev.db") as store:
    for run in (1, 2):
        print(f"run {run}:", ingest_sysmon(store, max_events=500))

    q = Query(store)
    end = datetime.now(timezone.utc)
    procs = q.events_in_window(end - timedelta(hours=2), end, category="process_create")
    print("process_create events in last 2h:", len(procs))

    for e in procs:
        tree = q.process_tree(e.process_guid)
        if tree and tree.children:
            print("\nprocess tree:")
            show(tree)
            print("\nancestors of the first child:")
            for a in q.ancestors(tree.children[0].event.process_guid):
                print(" ", a.image)
            break