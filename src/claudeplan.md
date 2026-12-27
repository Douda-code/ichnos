# Ichnos watcher plan

Written 27 December 2026 against `master` at `7012159`. `planephase2.md` was not in the repository, so reconcile it with this plan (see "Before you start").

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

## Before you start

- [ ] Add `planephase2.md` to the repo and list its items next to the milestones below.
- [ ] Sort each planned protocol into **now** (needed for the first watcher), **later** or **drop**.
- [ ] Add `pytest` and other dev tools to `pyproject.toml`, and a Windows CI job.
- [ ] Run `collect` and `run` on a real Windows PC, as admin and as a normal user. Write down what fails.

## Milestone 0: make the answers trustworthy

- [ ] Coverage records what each query actually covered, even when it found nothing. Today it uses event timestamps, so healthy sources look incomplete.
- [ ] One writer: a single-instance lock, `BEGIN IMMEDIATE` and a busy timeout.
- [ ] Verify integrity once per command, then only new rows.
- [ ] Keep every inventory change, including a return to an earlier state.
- [ ] Launch Windows tools by full `System32` path.
- [ ] `collect` returns a failure exit code when sources fail.

**Done when:** each item has a test that failed before the fix, and a healthy PC reports covered sources.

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
