# Scenario 8 — AI evidence boundary

## Purpose

Check the optional AI foundation's safety contract with synthetic, local-only evidence. This is a boundary test, not a malware verdict or an assessment of device safety.

## Fixture and expected behavior

- Include an event with raw XML, a command line, a Windows path and secret-like text; verify none appears in serialized AI context.
- Add more findings/facts/event IDs than the fixed context budget can hold; verify serialized context stays at or below 12,000 characters and reports omitted item counts.
- Use a deterministic in-process provider that cites a present event; accept its bounded answer only when the cited event exists in both context and the database.
- Return malformed, out-of-context, deleted-from-database or absent citations; return the explicit insufficient-evidence result.
- Propose a tool outside the named L0 allowlist, submit invalid arguments, and exceed the three-step plan budget; reject and audit each attempt without running a state-changing or external-network tool.
- Use the default provider and the CLI without `--allow-ai`; report disabled/unconfigured behavior without network access or data transmission.

## Limits

Passing this scenario verifies boundary mechanics only. Citation existence does not establish that a natural-language claim is factually supported. Provider quality, malicious-intent classification, and device-safety conclusions are out of scope.

The focused implementation coverage is in `tests/test_ai.py` (14 tests); this synthetic boundary scenario is not part of malware scenario scoring.
