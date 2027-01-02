# Ichnos watcher plan

Written 27 December 2026 against `master` at `7012159`. This is the active plan. `planphase2.md` is a separate proposal and is not a prerequisite; keep it deferred unless its recommendations are explicitly adopted.

## The goal

Ichnos is a quiet companion on a Windows PC. It watches what comes in, what goes out and what changes, and explains it in everyday language.

It is a **watcher, not a wall**. Defender and the firewall block. Ichnos observes, explains and suggests one next step.

This builds on the `ichnos watch` design already in `docs/plan.md`.

## Rules that do not change

1. Watch constantly, speak rarely.
2. Rules and decision trees decide. AI is not needed for any milestone here.
3. Never say "safe", "clean" or "protected".
4. "I couldn't check" is a valid answer and is always shown when true.
5. Data stays on the PC. Anything sent out is opt-in.
6. Ichnos changes nothing on the PC without the user's approval. The one setup step (Sysmon) is explained and agreed to first.
7. No kernel driver, no traffic decryption, no browser extension.

## Shape

```
Windows logs + Sysmon + periodic snapshots
        |
Collector   small, elevated, reads new events only, bookmarked
        |
Store       SQLite, one writer
        |
Protocols   one decision tree per question
        |
Notifier    runs as the normal user: log, daily summary, interrupt
```

Keep the collector tiny, because it is the only part with elevated rights. Parsing text for display, the interface and any future AI stay outside it.

## Before Milestone 1

- [x] Add a Windows CI job (`.github/workflows/windows-tests.yml`). The full suite also passes locally on Windows.
- [ ] Validate `collect` and `run` in the Windows VM, as admin and as a normal user. Do not run these host-collection checks on the development machine. Record the VM configuration, privilege level, output, and failures here before starting Milestone 1.

**VM validation status:** partial results recorded below; no host collection was run on the development machine. Repeat and record the runs with privilege state, Windows build, and exit codes confirmed before Milestone 1.

**VM test notes (28 December 2026):** On Windows with Python 3.12.10, `py -m pytest -q` passed (288 tests). PowerShell activation was blocked by execution policy; subsequent commands used the `py` launcher and globally installed package rather than the created `.venv`. README setup now documents direct `.venv` executable use, which avoids changing execution policy. In the first collection session, Sysmon, Security, and log-clear queries reported access denied while Defender, PowerShell, System, download tags, services, and tasks returned records. `run` and `status` reported incomplete coverage. In the later session, Sysmon and Security queries returned records, but Sysmon reached the 5,000-event limit and coverage remained partial; this is consistent with the configured cap and requires repeated `ichnos run` catch-up reads until the limit is no longer reached. Defender's exact partial-coverage reason was not retained, so its cause cannot be established from these notes. The session elevation state, Windows edition/build, and command exit codes were not captured, so validation as both explicitly confirmed privilege levels is still outstanding. The pasted `run` output also said “Confirmed in this window” despite “No primary findings recorded”; the current result-state logic and regression test report “Possible but undercovered” for an empty undercovered result.

## Milestone 0: make the answers trustworthy

- [x] Coverage records successful collection intervals separately from event timestamps, including empty results and failures.
- [x] One writer: `BEGIN IMMEDIATE`, a busy timeout and a cross-process per-database collection lock are in place.
- [x] Verify integrity once, then verify only trusted appended rows; unrecognized or external writes force a full verification.
- [x] Keep every inventory change, including a return to an earlier state; service snapshot history has a running→stopped→running regression test.
- [x] Launch Windows tools by full `System32` path, including Sysmon and Defender event queries.
- [x] `collect` returns a failure exit code when any configured source fails, even if another source succeeds.

**Acceptance gate: NOT MET.** The checked items above have code/tests, but acceptance also requires a healthy Windows VM to demonstrate covered sources. The recorded VM runs are partial and do not meet that criterion; do not start Milestone 1 until the VM runs below are repeated with the missing evidence recorded.

**Done when:** each item has a test that failed before the fix, and a healthy PC reports covered sources. Record `run --json` output (including source coverage reasons and diagnostics), `status`, Windows edition/build, confirmed privilege level, command exit codes, and any policy/retention limitations for both an admin and a normal-user run. Do not run these collection checks on the development machine.

## Milestone 1: watch continuously

- [ ] Subscribe to event channels and save a bookmark per channel (for example `EvtSubscribe` through `pywin32`).
- [ ] Commit the events before advancing the bookmark, so a crash repeats events and does not lose them.
- [ ] Snapshot startup items, services, tasks and listening ports on a timer.
- [ ] Record Ichnos's own gaps: stopped, asleep, log cleared, sensor off.
- [ ] Delete old data automatically. Start with 30 days.
- [ ] Add `ichnos watch start`, `stop` and `status`, with a visible on/off state.

**Done when:** it runs for 72 hours, survives reboot and sleep, loses no test events and reports every gap you cause on purpose. Record CPU, memory and database size, then set limits.

## Milestone 2: five protocols

Each protocol answers one question and returns one level:

| Level | Meaning |
|---|---|
| Quiet log | Visible only if the user looks |
| Daily summary | Worth knowing, not urgent |
| Interrupt | Needs attention now |

Build them in this order:

1. **Watching stopped:** logs cleared, Sysmon stopped or its settings changed.
2. **Antivirus changed:** protection turned off, exclusion added, detection reported.
3. **New startup item.**
4. **New service or scheduled task.**
5. **New program talking to the internet**, or a new listening port.

Example for a new startup item:

```
Can Ichnos read the details?
  no  -> summary: "Something was added, but I couldn't check it."
  yes -> Did it arrive with a recent install?
           yes -> summary
           no  -> Signed AND in a normal program folder?
                    yes -> summary, marked "worth a look"
                    no  -> interrupt
```

A signature or a familiar folder is a clue, not proof.

Every notice contains:

- what happened and when
- why Ichnos is mentioning it
- the ordinary explanation it could have
- one next step
- what Ichnos could not check
- the evidence, behind a "details" button

**Done when:** each tree has tests for every branch, including "couldn't check".

## Milestone 3: make it usable by regular people

- [ ] Desktop notifications and a one-page daily summary.
- [ ] "This is expected" button that records who approved what and when. It can be undone.
- [ ] Group bursts so one update does not produce dozens of notices.
- [ ] Setup that explains, in plain words, what is watched and why admin rights are needed.
- [ ] Check Sysmon's licence and install options before shipping it with Ichnos.
- [ ] Clean uninstall that offers to delete the data.
- [ ] Restrict access to the database, and encrypt sensitive fields.

**Done when:** five non-technical people can each say what a notice means and what they would do next.

## Milestone 4: live with it

- [ ] Run it on your own PC for a week, then on a few volunteers' PCs.
- [ ] Count interruptions and note which were worth it.
- [ ] Target: no more than one or two unjustified interruptions per week.
- [ ] Tune the rules before adding any new protocol.

## Later, in this order

1. **Known vulnerabilities:** match about ten common apps against CISA's KEV list, on the device. Say "this version has a known flaw", not "you were attacked".
2. **AI agent receipt:** compare what an agent says it did with what Windows recorded.
3. **Plain-language AI helper:** explains findings. It never decides them, and treats all log text as untrusted.
4. **Actions:** block, disable or quarantine, each approved by the user and reversible.

## Not doing yet

Sigma rules, IOC feeds, VirusTotal, memory analysis, PDF export, dashboards with charts, and other operating systems.

## Open decisions

- Is the watcher off until the user turns it on? (Suggested: yes.)
- What happens on a PC shared by a family? Who can see whose activity?
- What still works if the user declines Sysmon? Say clearly what Ichnos can no longer see.
