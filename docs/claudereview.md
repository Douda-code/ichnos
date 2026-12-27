# Review findings supplied for this task

This document records the review text and priorities supplied by the user. The
listed defects and reproduction claims are reported findings, not independently
verified conclusions. The review requests fixes in the following priority order:

1. **Coverage:** record the actual queried/observed collection interval and
   lower-bound/retained bounds rather than judging coverage only from event
   timestamp span. Quiet successful collection must not become partial simply
   because zero events exist. Preserve partial/unknown/covered semantics and add
   tests.
2. **Concurrent writes:** serialize writes with `BEGIN IMMEDIATE`, busy timeout
   and a single-run lock. Ensure chain tip is read and records are written under
   the same write transaction. Add overlapping-writer tamper/per-run tests.
3. **Performance:** avoid repeated full integrity verification; verify once per
   command/run when practical and add an incremental-verifiable or cached path if
   safe. Benchmarks/tests should avoid inaccurate claims.
4. **Permanent missed evidence:** add per-channel bookmarks or durable collection
   cursors, with bounded max record handling and explicit truncation/limit state.
   Resume from the newest safe bookmark rather than repeatedly missing older
   unseen records.
5. **Inventory state:** keep service/task state changes instead of discarding
   them; preserve state history and point-in-time semantics.
6. **Offline browser import:** import from temporary copies of History plus
   WAL/SHM; verify source/bundle after, not while, modifying the copied artifact;
   handle WAL-only and WAL+SHM consistently.
7. **Checkpoints:** verify checkpoints against a prefix/earlier chain state and
   allow normal collection after an established checkpoint. Add
   mismatch/tail/truncation tests.
8. **Windows executable paths:** resolve `wevtutil`, `schtasks`, `powershell`
   and other Windows tools to System32 or verified absolute paths; prohibit
   bare-name execution where possible.
9. **CLI exit codes:** return failure/non-zero for `collect` or regular protocol
   runs when every source fails or integrity/required preflight fails.
10. **Encoding:** choose consistent UTF-8/mbcs handling and add Windows-fixture
    tests or clearly isolated encoding behavior.
11. **At-rest and tamper protection:** at minimum surface storage-risk
    limitations accurately, ensure raw sensitive evidence policy, and add
    externally signed/exported checkpoint capability where existing HMAC
    foundation can support it. Do not overclaim tamper resistance.
12. **Medium/low cleanup:** fix undefined `_strip_query_fragment`, add pytest
    dev dependency, add Windows CI if repository/config does not prevent it, wire
    or remove unused modules, add license file, update README and remove or
    explain stray egg-info/messages/one-off scripts only if safe and requested.

The supplied review says it used Linux, Python, and tests, but does not specify
the distribution/version, Python version, exact test command, selected test
cases, or observed output. Those methodology claims have not been independently
verified. The supplied text includes no native Windows validation evidence.
These details and platform gaps must not be presented as resolved.

The supplied validation instructions are: make surgical fixes, add regression
tests for every reproduced defect, run the smallest relevant tests followed by
the full suite, report platform limitations accurately, run wheel/build and
`git diff --check`, preserve `messages.json` and unrelated files, and do not
commit, push, or make GitHub changes.
