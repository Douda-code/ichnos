# Phase 2C query profile

## Method

The profile used an in-memory `SQLiteStore` with 20,000 synthetic normalized
events, spread one event per minute across 13.9 days. The data contained 4,000
PIDs, 4,000 process GUIDs, 50 exact-case user names, and a 3:1 Sysmon-to-Security
source mix. Queries were warmed twice and measured seven times; values below are
median wall-clock milliseconds on the local Python/SQLite runtime. This is a
repeatable local workload probe, not a representative Windows-host benchmark.
The narrow PID-near query was additionally measured 15 times because its
latencies are below normal single-run timer resolution.

The tested shapes correspond to stored-event time windows, exact source and
process pivots, and exact user/PID pivots over a one-day interval. Candidate
indexes were built and dropped against the same in-memory data, so their build
cost and query plan could be compared before they were added to the schema.

## Measurements and decision

| Query shape | Existing median | Candidate-index median | Index build | Decision |
| --- | ---: | ---: | ---: | --- |
| One-day timestamp range | 2.613 ms | — | — | Keep existing timestamp index |
| Exact process GUID | 0.016 ms | — | — | Keep existing process GUID index |
| Exact source, all rows | 32.150 ms in initial run; 21.945 ms in paired run | 19.216 ms | 17.5 ms | Do not add source index: the paired improvement was about 12% for a broad result returning 15,000 rows |
| Exact user within one day | 0.378 ms in initial run; 0.355 ms in paired run | 0.036 ms | 28.6 ms | Add `(user, timestamp)` index; paired query was about 9.9x faster |
| Exact PID within one day | 0.296 ms in initial run; 0.229 ms in paired run | 0.005 ms | 20.3 ms | Add `(pid, timestamp)` index; paired query was about 45.8x faster |
| PID within a 120-second window on each side | 0.0049 ms | 0.0034 ms | 14.8 ms | Little benefit for a narrow near-pivot; the existing timestamp index is already selective |

The paired measurements use the same database before and after the candidate
index, reducing run-to-run timing noise. The user/PID pivots return narrow
matches, while their indexes add approximately 20–29 ms of one-time construction
for 20,000 rows in this test. The improvement supports these two composite
indexes for repeated broad time-bounded lookups. The separate near-pivot
measurement shows that the PID index is not needed for a 120-second window;
the near-pivot API keeps the interval narrow and preserves half-open bounds.
No source index was added because the tested source query returns most rows and
the measured gain was modest.

File path/name pivots match several normalized columns and JSON detail keys;
file hashes can also occur in distinct detail fields. This probe did not justify
a single index without changing those semantics, so file lookups remain bounded
by the existing time-window path and no file index was added. Process identity
continues to prefer exact process GUIDs; PID and user pivots are contextual
filters and do not establish process identity.

## Limits

Synthetic distributions, SQLite cache warmth, result materialization, Python
version, and local storage affect these values. Re-profile on representative
host databases before introducing additional indexes or changing file-pivot
semantics. The tests assert query correctness and window boundaries, not timing
thresholds.
