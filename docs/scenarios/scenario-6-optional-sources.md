# Scenario 6: Account change with optional Sysmon and historical evidence

## Investigation question

Which selected account, process, and copied browser-history records were present
in the investigation window, and which optional sources were absent?

## Expected evidence and answer

- A Windows Security 4720 or 4732 record supports an account-change statement;
  the normalized `user` field is not presumed to identify the actor.
- A Sysmon process-create record supports a recorded process statement only
  when that event is present. Missing Sysmon process evidence does not establish
  that no process ran.
- A copied Chromium download supports weak historical context only. It does not
  establish a successful download or execution, and an absent history record is
  not evidence that no download occurred.
- PID and user pivots are contextual; process-instance attribution prefers an
  exact process GUID and does not join events solely by PID.

## Fixture measurements

`tests/test_phase2c.py` measures the deterministic findings with each optional
source toggled. The fixed core fixture has one account-change finding.

| Sysmon process event | Copied history event | Findings | Outcome |
| --- | --- | ---: | --- |
| Absent | Absent | 1 | `insufficient_evidence` |
| Present | Absent | 2 | `indicators_present` |
| Absent | Present | 2 | `indicators_present` |
| Present | Present | 3 | `indicators_present` |

The result categories count findings, not unique underlying activities. The
scenario answer keys explicitly expect absent source-specific findings in the
negative cases. These are fixture results, not claims about live host coverage.

## Coverage

Security auditing, Sysmon configuration, and offline browser-history retention
remain source-dependent. Each rule reports its required source coverage; the
scenario does not treat the presence or absence of one optional source as proof
about another source.
