# Project notes

## Encoding limitation

The Sysmon XML is read from `wevtutil` as UTF-8 text with a fallback replacement strategy. This is enough for the common Windows event logs, but it is still a lossy fallback: any undecodable byte sequence will be replaced rather than preserved exactly. That matters for analysis of command lines and other text fields when the original Windows encoding is not cleanly representable in UTF-8. The practical result is that the app can keep reading events without crashing, but some characters may not round-trip perfectly.

## Newest-first log order

The ingestion path reads the event log as a stream and then keeps the events in the order they were returned by the underlying Windows query. In practice, the event query is effectively newest-first when you ask for a recent window with `/rd:true`, which is useful for interactive review and for building a quick recent window of interesting events. The code does not impose a separate sort at ingest time; it relies on the telemetry source order and the query methods for later filtering.

## Incomplete-history limit

The Sysmon query is bounded by `max_events` and by the Windows `wevtutil`/event log window. That means the database will only ever contain a partial history unless the caller deliberately requests a larger or repeated window. This is an intentional limitation of the design: it avoids infinite reads and keeps the pipeline bounded while still capturing recent activity. It also means the project is best thought of as a sampled recent-history store rather than a complete forensic archive.

## Module summaries

### `src/ichnos/schema/event.py`

This module defines the canonical `Event` dataclass. It represents one sysmon event as a typed object with a timestamp, host, source, event ID, category, process metadata, and arbitrary extra data in `details`. It also enforces that the timestamp is timezone-aware and UTC, which keeps comparisons and database serialization consistent.

### `src/ichnos/store/sqlite_store.py`

This module is the persistence layer. It creates and manages the SQLite schema, serializes `Event` objects to rows, stores them in a single table, and exposes retrieval and filtering helpers such as window queries, process lookups, and parent-child process queries. It intentionally keeps the strict add methods as fail-fast paths so duplicates are not silently ignored in the main write API.

### `src/ichnos/collectors/sysmon.py`

This module reads Sysmon XML from the Windows event log and converts each event into the project’s `Event` dataclass. It parses root XML, extracts required fields, discards unsupported event IDs, and records malformed XML separately. The `ReadResult` object is a summary of what was accepted, what was unsupported, and what was malformed.

### `src/ichnos/query/api.py`

This module provides query helpers that sit on top of the SQLite store. It can list events in a time window, find process ancestors, and build a process tree from parent-child process relationships. The idea is to make later investigation and graph-style reporting easier without making the storage layer responsible for analysis logic.

### `src/ichnos/ingest.py`

This module is the ingestion boundary. It calls the Sysmon reader, inserts the accepted events using the bulk `add_new` path, and reports how many rows were inserted, how many were duplicates, and how many were unsupported or malformed. It is intentionally thin, so the database write behavior and the log reader remain cleanly separated.

### `milestone.py`

This is a tiny runtime marker used to record a development checkpoint. It prints a UTC timestamp so I can quickly note when a milestone was reached or when a pipeline iteration was tested.

### `tests/`

The tests validate the event schema, SQLite store behavior, Sysmon parsing, query logic, and ingest pipeline. They make the project easier to reason about and act as a safety net for repeated changes.
