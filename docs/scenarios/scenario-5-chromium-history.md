# Scenario 5: Copied Chromium download history

## Investigation question

What download does a verified, copied Chromium `History` database record in the selected time window?

## Expected evidence and answer

- A normalized `browser_download` event records the database-relative artifact path, artifact SHA-256, parser version, download ID, filename, and sanitized HTTP(S) redirect chain.
- Query strings, fragments, URL user information, visit URLs, page titles, and full local download paths are not retained by this parser.
- The record is weak historical context only. It does not establish a successful download, that the file still exists, or that it executed.
- History may be cleared or absent, and schema compatibility has only been fixture-validated for the selected Chromium schema.

## Coverage

The `chromium_history` source is registered. Offline imports record a collection run, but intentionally do not claim a continuous browser recording interval. A missing row is not evidence that a download did not occur.

## Fixture status

`tests/test_phase2b.py` creates a SQLite fixture containing a download, redirect chain, and private visit data. It asserts sanitized output, provenance, parser-drift handling, and the expected partial finding.
