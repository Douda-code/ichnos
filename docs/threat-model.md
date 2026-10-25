# Threat model

## Assets, attackers, and threats

- Privileged agent: attacker wants to gain or abuse local control of the collector. Mitigation: least privilege, keep the privileged collector tiny and separate. (Collector needs admin to read the Sysmon log.)
- Log tampering: attacker alters local evidence or database contents. Mitigation: PLANNED hash chain; currently the `.db` file is unprotected against edits by anyone with file access.
- Prompt injection via log content: attacker injects malicious text into file names, command lines, or URLs. Mitigation: treat all log content as data; the LLM gets read-only tools and must cite event IDs; deterministic code verifies claims.
- Secrets inside telemetry: attacker hides tokens or credentials in URLs or command lines. Mitigation: query strings are stripped from stored URLs (IMPLEMENTED for event 15); `raw` keeps the full XML as evidence and must NEVER be sent to an LLM or external service.
- Message-template substitution: attacker-controlled data alters rendered event text. Mitigation: parse XML only (IMPLEMENTED).
- Unusual or lookalike characters in file names: attacker confuses records with visually similar names. Mitigation: handle encoding losses carefully; see `notes.md` for known limitations.
- SQL injection from attacker-controlled data: attacker supplies malicious SQL in a command line or path. Mitigation: parameterized queries only (IMPLEMENTED; covered by a test).
- XML parsing: attacker sends a malicious XML payload. Mitigation: stdlib `ElementTree` is not hardened against entity-expansion attacks; input is a local Windows log so risk is low; PLANNED: `defusedxml`.
- Privacy: local-first storage and analysis; risk of exposing personal data in cloud-hosted LLM flows. Mitigation: planned encryption of the store, redaction before cloud LLM calls, explicit consent.
- Supply chain: attacker could compromise dependencies or release artifacts. Mitigation: pin and audit dependencies, signed releases. PLANNED.
- Update channel: attacker modifies software updates. Mitigation: signed updates. PLANNED.
- Privileged attacker can disable or evade Sysmon or swap its config: attacker suppresses evidence or changes the expected rule set. Mitigation: store the config hash and sensor health with the data. PARTLY implemented (sensor_health events; config hash not stored yet).

## Threat summary

- Primary risk: the collector sees privileged Windows log data and writes it to a local database.
- Design goal: keep evidence local, preserve raw XML, and ensure later analysis cites the exact event IDs that support every conclusion.
