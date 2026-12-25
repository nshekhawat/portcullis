# Benchmarks

Measured on the machine below, with `go test -run '^$' -bench …`. The budgets
come from `docs/SPEC.md` §5.9; the point of the table is to show the data plane
stays out of the way and the detection cycle stays well inside its slot.

| | |
|---|---|
| CPU | Apple M3 (8 cores) |
| Go | go1.27.5 darwin/arm64 |
| Date | 2026-12-25 |
| Module | `github.com/nshekhawat/portcullis` |

## Performance budget

| Benchmark | Budget | Measured | Result |
|---|---|---|---|
| `BenchmarkTierLookup` | ≤ 50 ns/op, **0 allocs** | 19.6 ns/op, 0 allocs | ✅ 2.5x headroom |
| `BenchmarkRecorderRecord` | ≤ 150 ns/op, 0 allocs, never blocks | 15.4 ns/op, 0 allocs | ✅ 9x headroom |
| `BenchmarkRecorderRecordFull` (drop path) | never blocks | 7.0 ns/op, 0 allocs | ✅ |
| `BenchmarkMiddleware_Memory` (judgment off) | — | 977 ns/op | baseline |
| `BenchmarkMiddleware_Memory_WithTier` (judgment on) | added overhead ≤ 1 µs/op | 956 ns/op | ✅ difference is inside run-to-run noise |
| `BenchmarkInspect/get` | ≤ 5 µs/op | 1.8 µs/op | ✅ 2.7x headroom |
| `BenchmarkInspect/post` (small JSON body) | ≤ 5 µs/op | 2.9 µs/op | ✅ 1.7x headroom |
| `BenchmarkInspect_Hostile` (worst input found) | ≤ 5 ms/op | 1.8 ms/op | ✅ 2.8x headroom |
| `BenchmarkText` + `BenchmarkSubmit` (hand a request to the model) | ≤ 1 µs/op, never blocks | 365 + 304 ns/op | ✅ 1.5x headroom |
| `BenchmarkDetectorSelect` (100k identities) | ≤ 50 ms per cycle | 9.5 ms/cycle | ✅ 5x headroom |

Reproduce:

```bash
go test -run '^$' -bench 'BenchmarkTierLookup$'        -benchtime 200000x ./internal/policy/
go test -run '^$' -bench 'BenchmarkRecorderRecord'     -benchtime 500000x ./internal/signals/
go test -run '^$' -bench 'BenchmarkMiddleware_Memory'  -benchtime 200000x ./internal/middleware/
go test -run '^$' -bench 'BenchmarkInspect|BenchmarkText' ./internal/inspect/
go test -run '^$' -bench 'BenchmarkSubmit'             ./internal/scoring/
go test -run '^$' -bench 'BenchmarkDetectorSelect'     -benchtime 50x     ./internal/detect/
```

## The local model

Measured with the default precision unless noted, on one core.

| | default | `int8` |
|---|---|---|
| Score one typical request | 6.4 ms | 3.9 ms |
| Score one very long request (256 tokens, the maximum) | about 29 ms | not measured |
| Tokenize a typical request | 1.2 µs | same |
| Tokenize the worst input found | 2.8 ms | same |

Loading takes about 0.1 s. The process grows from about 30 MB to 250 MB on
macOS; a container on Linux used 140–195 MB. None of this time is spent while a
client waits.

```bash
make test-model                                        # download it and run the tests that need it
PORTCULLIS_JUDGMENT_MODEL_DIR=<dir> go test -run '^$' -bench . ./internal/model/
```

## How good is the classifier?

`internal/model/testdata/requests.jsonl` holds 120 requests written by hand: 50
attacks, and 70 harmless requests picked to be awkward, such as searches for SQL
terms, administration pages and tracking parameters. Ordinary traffic is easier
than these 70. The sample is small, so read the numbers as rough.

| Score from which a request is suspicious | Attacks flagged | Awkward harmless requests flagged |
|---|---|---|
| 0 | 68% | 16% |
| 1 | 68% | 13% |
| **2 (default)** | **64%** | **13%** |
| 3 | 50% | 4% |

With `int8` at the default threshold: 62% and 11%. The area under the ROC curve
is 0.83, and 0.82 with `int8`.

One in eight false alarms would be far too many to act on. That is why a score
alone does nothing, and why a client has to collect several that also failed.

The inspection rules on the same sample:

| Finding | Attacks | Harmless requests | Consequence in enforce mode |
|---|---|---|---|
| exploit payload or secret file | 27 of 50 | 0 of 70 | `403` |
| probe for a sensitive path | 17 | 13 | counts against the client if the request fails |
| suspicious | 3 | 3 | none on its own |
| nothing | 3 | 54 | |

These rules were developed alongside this sample, so expect them to do worse on
attacks nobody here thought of.

**What the model adds** is the hunt for things no rule lists:
`/internal/admin/settings`, `/api/v1/admin/export`, `/admin/backup/db`,
`/export?file=/var/log/syslog`.

**What it misses** and the rules catch: `/id_rsa`, `/shell.php?cmd=id`,
`SLEEP(5)`, `;id`, unsigned tokens.

**What neither catches:**

- An unfamiliar exploit that works. If the application answers `200`, nothing but
  the model speaks against the request, and that is not enough to act on.
- A web shell under an ordinary name, such as `/uploads/shell2.php?cmd=whoami`.
- Attacks on business logic, or with valid credentials: their requests look like
  everyone else's.
- Payloads in headers the rules do not cover, in compressed or binary bodies, or
  past the first 8 KiB of a body.

## Notes on the numbers

- **Tier lookup** is a sharded `map[string]TierEntry` read under an `RWMutex`,
  and `TestTierLookup_NoAllocs` asserts the zero-allocation property directly
  (not just via the benchmark), so a future change that starts boxing keys fails
  the test rather than quietly costing the request path.
- **Observation recording** is a non-blocking channel send. The 13–34 B/op
  reported alongside 0 allocs/op is the runtime's per-op accounting for the
  buffered channel's internal slots, not a heap allocation on the send path;
  `allocs/op` is the number that matters and it is zero. When the buffer is
  full, `Record` takes the drop branch and is *faster*, which is the required
  behavior: an overwhelmed pipeline must never stall a request.
- **Middleware with the judgment plane on vs off** should be read as "no
  measurable difference". Both runs include `httptest`, gin's routing, the
  limiter and the proxied handler; the tier lookup is ~20 ns against ~980 ns of
  surrounding machinery. Neither includes inspection, which has its own rows.
- **Inspection** is measured separately because it depends on the request. The
  hostile case is 8 KiB built to make every rule work hardest. Expressions run in
  time linear in the input, so there is no input that makes them explode.
- **Detector selection** allocates, because it builds the suspect list and its
  semantic features once per cycle. That is off the request path and runs every
  `detection.interval`, so 444 KB/cycle at 100k identities is acceptable; the
  budget check is the wall-clock number.

## Where the time goes at 100k identities

| Phase | Notes |
|---|---|
| window snapshot | copies the live sub-bucket counters per identity |
| scoring | nine clamped features, per identity |
| ranking | bounded insert into a top-N list, so a hopeless candidate costs one comparison |
| evidence | path matching over ≤ 8 sampled paths, plus a prefix-campaign pass over the selected suspects |