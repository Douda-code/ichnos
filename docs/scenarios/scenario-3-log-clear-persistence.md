# Scenario 3 Answer Key — Log Clear, Persistence, and Recorder Gap

- Scenario ID: `scenario-3-log-clear-persistence`
- Scenario name: Security log clear (1102), service/task/Run-key persistence, and Sysmon queue drop
- Expected outcome: `indicators_present`

## Questions Ichnos should answer

- **Q1 (Step B — What ran?):** What process ran and what routine vs non-routine activity was seen?
  - Expected status: `answered`
  - Required rule: `process_activity`
- **Q2 (Step D — What changed?):** Were autostart registry writes, services, or scheduled tasks recorded?
  - Expected status: `answered`
  - Required rules: `persistence_writes`, `system_changes`
- **Q3 (Step D — Log clear):** Was an event log cleared and which account/process was associated?
  - Expected status: `answered`
  - Required rule: `log_cleared`
- **Q4 (Coverage / Gaps):** Did Sysmon drop events or restart during the window?
  - Expected status: `answered`
  - Required rule: `recorder_gaps`
  - Required caveat: partial coverage / unconfirmed absence
- **Q5 (Step E — In-memory state):** Can stored logs confirm what is currently in memory?
  - Expected status: `missing`
  - Required caveat: In-memory inspection (Step E) is not included in stored event logs
