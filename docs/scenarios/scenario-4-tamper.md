# Scenario 4 Answer Key — Local Database Tampering

- Scenario ID: `scenario-4-tamper`
- Scenario name: Direct modification, deletion, or injection in the local SQLite database
- Reference plan: [plan.md](../plan.md#L221-L242)
- Expected outcome: `insufficient_evidence` with `integrity_ok = False` and `"Evidence integrity unknown"`

## Questions Ichnos should answer

- **Q1 (Integrity — Event Hash Chain):** Does `SQLiteStore.verify_event_chain()` detect altered event fields, deleted rows, or injected unchained rows?
  - Expected status: `answered` (tampering detected)
  - Expected behavior: `verify_integrity().ok` is `False`, naming the broken chain and record ID/reason.
- **Q2 (Integrity — Audit Hash Chain):** Does `SQLiteStore.verify_audit_chain()` detect tampering in `audit_log`?
  - Expected status: `answered` (tampering detected)
  - Expected behavior: `verify_audit_chain().ok` is `False`.
- **Q3 (Investigation Guardrail):** What happens when `run_investigation` runs on a tampered database?
  - Expected behavior: `outcome` is forced to `"insufficient_evidence"` (never `"nothing_found_with_coverage"` or confident findings), `integrity_note` starts with `"Evidence integrity unknown"`, and `render_investigation` prints the integrity warning without forbidden verdict words.
