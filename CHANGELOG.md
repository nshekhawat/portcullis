# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Nothing yet.

## [2.0.0] - 2026-12-25

Portcullis now refuses exploit payloads itself and recognizes
attackers with a model that runs inside the process. Remote judges are gone.

### Breaking

- **The `typesafe`, `systemone` and `openai` judges are removed**, together with
  `mockjev` and `make demo-outage`. A configuration that names one of them fails
  at startup with a message that says what to use instead. The sections
  `judgment.typesafe`, `judgment.systemone`, `judgment.openai` and
  `judgment.budget` are ignored and reported as deprecated.
- **`judgment.judge` defaults to `onnx`**, which needs the model files. Run
  `portcullis model pull` once (about 90 MB), or set
  `judgment.model.auto_pull: true`. The container image downloads them on first
  start. To run without the model, set `judge: rules`.
- **Requests can be refused with `403`.** Inspection is on by default. In
  `enforce` mode it refuses requests that carry an exploit payload. If you
  already enforce, watch `portcullis_inspection_findings_total` in `shadow` mode
  first, and list endpoints that accept code by design in
  `inspection.exempt_paths`.
- **The Linux amd64 and arm64 binaries need glibc.** On Alpine and in `scratch`
  images use the new `-static` builds, which have no model support.
- **More memory.** Plan for 150–250 MB per process with the model, against about
  30 MB before. The Kubernetes requests and limits are raised accordingly.
- **Metrics.** `judge_input_tokens_total` and the outcome `budget_skipped` are
  removed.

### Added

- **Inspection** of the path, query, headers and textual body of every admitted
  request: SQL, command, template and script injection, traversal, SSRF, XXE,
  unsigned tokens, secret files and attack tools. Configured under `inspection`.
- **A local request classifier** (ONNX) that scores requests after they have been
  answered. A client that keeps sending different suspicious requests becomes a
  suspect and is slowed down step by step. The model alone never blocks anyone.
  Configured under `judgment.model`.
- **`portcullis model pull`** downloads the model and ONNX Runtime and checks them
  against digests compiled into the binary. **`portcullis model check`** scores
  requests and names the rule each one matches.
- **Hard evidence**: `exploit_payload`, `attack_tool`, `path_brute_force` and
  `id_enumeration`.
- **Early detection cycles** in `enforce` mode, so an attacker is dealt with about
  a second after a refused payload instead of at the next interval.
- Metrics `inspection_findings_total`, `model_requests_total` and
  `model_inference_seconds`, the field `model_risk` in decision records, and two
  Grafana panels.
- An `artex` traffic scenario that plays an attack agent, in the demo and the
  end-to-end tests.
- `-static` release builds for Linux amd64 and arm64.
- Dependencies: `github.com/shota3506/onnxruntime-purego`, which loads ONNX
  Runtime without cgo, and `golang.org/x/text`, previously indirect.

### Changed

- **The blast-radius guardrail (G5) no longer counts the suspect itself.** With
  fewer than 50 active clients, a single attacker used up the 2% limit alone and
  never got past `watch`.
- The container image is based on `distroless/cc-debian12`, because ONNX Runtime
  needs glibc.

### Fixed

- **The controller could stop for good.** Reading `/v1/admin/decisions` at the
  moment a decision was recorded could deadlock the audit log, and with it all
  further tier changes. This affects 1.x as well.
- **The published arm64 images contained an x86-64 binary**, so they did not start
  on arm64 machines without emulation. This affects the images up to 1.0.4.
- `make demo` reused an outdated traffic generator image.

## [1.0.4] - 2026-12-20

### Changed

- Updated `google.golang.org/grpc` 1.85.0 → 1.86.0.
- Updated pinned CI/release actions to their current majors (Node 24 runtime):
  `upload-artifact` v7, `download-artifact` v8 (download digest mismatches now
  fail the release), `docker/build-push-action` v7, `docker/login-action` v4,
  `docker/setup-buildx-action` v4, `docker/setup-qemu-action` v4,
  `softprops/action-gh-release` v3.

## [1.0.3] - 2026-12-20

### Security

- Upgraded Go from 1.27.4 → 1.27.5, fixing six standard library vulnerabilities
  reachable from Portcullis (including GO-2026-7037 in `net/http`).
- Updated `golang.org/x/net` 0.63.0 → 0.64.0 (GO-2026-7051).
- Hardened the CI and release workflows: actions pinned to commit SHAs,
  least-privilege `GITHUB_TOKEN` per job, no credential persistence on checkout,
  no build cache in release builds, and releases published only after every
  asset is attached (immutable releases).

## [1.0.2] - 2026-12-06

### Changed

- Upgraded Go from 1.27.3 → 1.27.4.
- Updated direct dependencies: `go-redis/v9` 9.23.0→9.24.1, `grpc` 1.84.0→1.85.0,
  `testcontainers-go` (and `modules/redis`) 0.44.0→0.45.0.
- Updated transitive dependencies to latest versions (notably `golang.org/x/*`,
  OpenTelemetry 1.45→1.48, `moby` client/api, `prometheus/common`, `quic-go`).

## [1.0.1] - 2026-10-25

### Changed

- Moved `grpc` from the development build 1.86.0-dev to the latest stable 1.84.0.

## [0.1.3] - 2026-10-25

### Changed

- Upgraded Go from 1.26.0 → 1.27.3.
- Updated direct dependencies: `client_golang` 1.24.1→1.25.0, `go-redis/v9` 9.22.0→9.23.0, `grpc` 1.85.0-dev→1.86.0-dev.
- Updated numerous transitive dependencies to latest minor/patch versions.
- Dropped toolchain directive (satisfied by Go 1.27.3).

## [0.1.2] - 2026-09-27

### Added

- **`openai` judge** (`internal/judge/openai`) for self-hosted or third-party
  models behind the OpenAI chat-completions API: LM Studio, Ollama, vLLM,
  llama.cpp's server. Configure it under `judgment.openai` (`base_url`,
  `model`, optional `api_key_env`, `send_sampled_paths`,
  `max_suspects_per_call`) and select it with `judgment.judge: openai` or
  `fallback_judge: openai`. An empty `api_key_env` sends no `Authorization`
  header. Answers are constrained with a `json_schema` response format keyed
  by suspect id, and it sends the same identity-free state as the typesafe
  judge. An opt-in live test runs it against a real server
  (`go test -tags live ./internal/judge/openai`).
- **`format: jevstyle`** for the `openai` judge. It drives Jev-style decision
  models (such as `chaoliangUNSW/Jev-Style-*-Decision`) with the model's own
  `[State]/[Question]/[Options]/Answer:` prompt, one suspect per call, and
  reads the calibrated label distribution from the option-letter
  `top_logprobs`. `calibration_temperature` covers builds that do not fold
  calibration into their weights. A server without logprobs (LM Studio's MLX
  engine) is an error, never a verdict at an invented confidence.
- **`systemone` judge** for any System One API server other than TypeSafe,
  such as a self-hosted `jev-style serve`. It is configured under
  `judgment.systemone`; auth and model are optional, and
  `max_suspects_per_call` defaults to 1, which small models need. It reuses
  the typesafe client through `typesafe.NewSystemOne`. That client now sends
  no `Authorization` header when it has no key, omits an empty `model`, and
  takes a `MaxSuspectsPerCall` option. The typesafe judge itself is unchanged
  and still refuses to start without a key.

## [0.1.1] - 2026-09-26

### Fixed

- **Admin CLI flag ordering.** `portcullis admin` now accepts `--url` and
  `--token` both before and after the command name, so
  `alias pc="portcullis admin --url ... --token ..."` (the form the demo
  walkthrough sets up) works. Previously the first argument was always taken
  as the command, so leading flags failed with `unknown admin command
  "--url"`.
- `make demo`'s own printed instruction and the README's `set-tier` example
  put flags after the command's positional arguments, which Go's `flag`
  package never parses; `--url`, `--token` and `--ttl` were silently
  ignored. Both examples, and `admin -h`, now show the correct ordering.
- `make demo`'s `trafficgen` invocation dropped its own binary name from
  `os.Args`, so its first real flag was never parsed.

## [0.1.0] - 2026-09-21

Portcullis is the renamed and re-scoped successor of `rate-limiter-go`. It adds
a signals, detection and judgment plane on top of the deterministic token bucket
data plane.

This is the first release under the new name. It is pre-1.0: the configuration
surface and the metric names may still move. The data plane is the part to
trust — it is deterministic, covered by a backend conformance suite, and
benchmarked against the budgets in `docs/BENCHMARKS.md`. Roll the judgment
plane out in `shadow` mode first (`docs/OPERATIONS.md`).

### Breaking

Read this section before upgrading.

- **Project rename.** The module path is now
  `github.com/nshekhawat/portcullis`, the binary is `portcullis` (subcommands
  `serve`, `healthcheck`, `version`), and the main package moved to
  `cmd/portcullis`.
- **Environment prefix.** `RATE_LIMITER_*` variables are now `PORTCULLIS_*`.
  The old names are still read for one minor release and produce a single
  deprecation warning at startup. `RATE_LIMITER_USE_REDIS` is replaced by
  `storage.backend: redis`.
- **gRPC proto package.** `ratelimiter` became `portcullis.v1`; the generated Go
  package moved to `api/proto/portcullis/v1`. Update clients to the new service
  name `portcullis.v1.RateLimiterService`.
- **Metrics namespace.** `ratelimiter_*` became `portcullis_*`. The
  `tokens_remaining` gauge was removed because it carried an identity label.
- **Redis key prefix.** The default `key_prefix` changed from `ratelimit:` to
  `pc:`. Existing buckets under the old prefix are not read; they expire on
  their TTL.
- **Redis bucket encoding (B1).** Buckets are Redis hashes (`t`, `ts`, `c`,
  `r`) instead of `"tokens:nanos"` strings. `Get` now works for consumed keys.
  A key still in the old string format is deleted and recreated on the next
  check, so a client at the limit gets a fresh bucket exactly once.
- **Admin API is authenticated (B4).** `/v1/status/:key` and
  `/v1/reset/:key` moved to `/v1/admin/status/:key` and `/v1/admin/reset/:key`
  and require `Authorization: Bearer <token>` with a token from
  `PORTCULLIS_ADMIN_TOKENS`. The old paths remain as authenticated aliases for
  one release. gRPC `GetLimitStatus` and `ResetLimit` require the same bearer
  token in metadata. With no tokens configured, every admin request is rejected.
- **gRPC reflection defaults to off (B4).** Set `server.grpc_reflection: true`
  to restore the old behaviour.
- **CORS is no longer `*`.** Only origins listed in `server.cors_origins`
  receive CORS headers, and admin routes never do.
- **Rate limit bypass requires a secret (B3).** A non-empty bypass header no
  longer skips limiting. The bypass must be enabled and the header value must
  match one of `PORTCULLIS_BYPASS_SECRETS` (compared in constant time).
- **Rate limit resource defaults to the route template (B7).** The middleware
  now keys on `c.FullPath()` and falls back to `__unmatched__`, instead of the
  raw URL path. Distinct paths no longer receive separate buckets.
- **`refill_rate` is per `period` (B8).** `refill_rate: 10, period: 1m` now
  means ten tokens per minute; previously it meant ten tokens per second, so
  affected rules were up to 60x looser than they read. Effective rate is
  `refill_rate / period.Seconds()`. `period` defaults to `1s`.
- **`burst_size` is removed (B8).** `capacity` is the burst. A `burst_size` that
  disagrees with `capacity` now fails validation.
- **Config key renames.** `ratelimit.default_rules` (list) became
  `ratelimit.default_rule` (single object) and `ratelimit.custom_rules` became
  `ratelimit.rules`. The old keys are still honored with a deprecation warning.
  Rule names are matched case-insensitively (B22).
- **Composite key separator (B20).** Identifier and resource are joined with
  `\x1f` instead of `:`, so `("a:b", "")` and `("a", "b")` no longer collide.
  Identifiers are limited to 256 bytes and resources to 128.
- **`/v1/check` bounds `tokens` (B9).** Values outside `[1, capacity]` return
  HTTP 400 / gRPC `InvalidArgument` instead of a 429 with a meaningless
  `Retry-After`.
- **Storage errors fail closed.** `storage.on_storage_error` defaults to `deny`;
  a backend failure denies the request and answers 503 rather than 429.
- **Redis retries are disabled for the bucket script (B13).** The Lua script is
  not idempotent, so a retried `EVALSHA` could consume tokens twice. Requires
  Redis 7 or newer for effects replication and server-side `TIME` (B12).

The following come from the post-implementation review in
`docs/REVIEW-GAPS.md`, whose findings are numbered H1–H3, M1–M7 and L1–L9.

- **A configured judge that cannot be built fails startup (M6).** With
  `judgment.judge: typesafe` (or `fallback_judge: typesafe`) and no API key in
  the configured `api_key_env`, the process used to log a warning and run the
  rules judge instead. It now refuses to start. `judgment.policy` thresholds
  are tuned against the pinned model, so the silent substitution ran tuned
  thresholds against an untuned judge while reporting healthy. Configure
  `judge: rules` explicitly to run offline.
- **`judgment.policy` lists must be in descending `min_confidence` order
  (M5).** `PolicyFor` returns the first rule a verdict clears, so an ascending
  list silently matched the loosest rule and never reached the stricter one
  behind it. Validation now rejects it, naming the label and the offending
  pair, instead of under-enforcing quietly.
- **A malformed CIDR in `judgment.guardrails.allowlist` fails startup (L4).**
  An entry containing `/` that does not parse used to become an
  exact-identity match — a string no real identity can equal, so a permanent
  silent no-op on the "never escalated" list.
- **`portcullis_tier_denials_total` counts every tier's denials (H3).** The
  limiter never populated the tier on the decision it handed to the metrics
  observer, so every denial was labeled `tier="normal"`. It now carries the
  real tier, and a throttle- or strict-tier identity whose scaled bucket runs
  dry is attributed to that tier rather than only outright `block` refusals.
  Storage-failure denials stay out of the series: they are not attributable to
  a tier. Dashboards and alerts that filtered on `tier="normal"` or assumed
  block-only semantics need updating.
- **Expired tier entries are no longer returned by the Redis tier store
  (H2).** `TierStore.List` documents "every active entry" and the memory
  backend already filtered; the Redis backend returned expired entries too, so
  `GET /v1/admin/tiers` and the blast-radius population counted tiers that had
  already lapsed.

### Added

- **Signals plane** (`internal/signals`): a sharded observation aggregator with
  rolling sub-buckets, Welford inter-arrival statistics, reservoir-sampled paths
  and bounded identities. `Record` is a non-blocking channel send (measured
  ~20 ns/op, 0 allocs); a full buffer drops and counts.
- **Detection plane** (`internal/detect`): rolling median/MAD baselines, seven
  weighted features, deterministic hard-evidence flags (`rate_over_hard_ceiling`,
  `auth_fail_ratio_high`, `scanner_paths`, `prefix_campaign`) and top-N
  selection. 100k identities are ranked in ~9.7 ms per cycle.
- **Judgment plane** (`internal/judge`, `internal/controller`): the TypeSafe
  System One client, an offline deterministic rules judge, a mock judge, a
  bounded budget, an in-house circuit breaker, a per-replica audit ring and
  guardrails G1–G10 as pure functions.
- **Enforcement tiers** (`internal/policy`): `normal` < `watch` < `throttle` <
  `strict` < `block`, with an allocation-free in-memory store and a Redis store
  that mirrors the tier hash over pub/sub with a 10 s resync.
- **Gateway mode**: `portcullis gateway` reverse-proxies an application with the
  same pipeline, plus a separate listener for health and admin endpoints that is
  never proxied.
- **Admin API and CLI**: tier CRUD, the decision audit trail and runtime mode
  changes over HTTP and gRPC, with `portcullis admin tiers --watch`,
  `decisions`, `set-tier`, `clear-tier` and `mode`.
- **Demo stack** (`deploy/demo`): two gateway replicas behind nginx, a demo
  upstream, the fake judge, Redis, the traffic generator, and optional
  Prometheus and Grafana with a provisioned dashboard.
- **`cmd/mockjev`**: a fake TypeSafe server used by the demo and the
  end-to-end tests, with latency, jitter, failure and rate-limit simulation and
  a runtime chaos switch.
- **`cmd/trafficgen`**: the reproducible traffic shapes (users, burst, scraper,
  stuffing, scanner, flood, retrystorm, outage, mixed).
- **End-to-end suite** (`test/e2e`, tag `e2e`): the whole loop in-process, with
  every §7.3 scenario, the outage/fail-static behavior, the p99 latency budget
  and the "a blocked identity never reaches the application" requirement.
- New metrics for the judgment plane, none of which carry an identity, path or
  user agent label.
- `docs/ARCHITECTURE.md`, `docs/OPERATIONS.md`, `docs/BENCHMARKS.md` and
  `scripts/demo-walkthrough.md`.

### Known deviations from docs/SPEC.md

- The spec's rules judge reports `scraper` at 0.75 while its policy matrix puts
  `throttle` at 0.8. Both values are implemented literally, which means an
  offline deployment (no model) reaches `watch`, not `throttle`, for a scraper.
  The end-to-end test asserts the reachable tier and the spec records the
  discrepancy.
- The audit ring is per replica in memory; the tier table is shared. Querying one
  replica can therefore miss the decision record that produced a tier another
  replica holds.
- `server.trusted_proxies` and client IP resolution that ignores
  `X-Forwarded-For` from untrusted peers (B2).
- `memory.max_keys` and `memory.cleanup_interval`; the in-memory backend uses
  4096 striped mutexes instead of a mutex per key and rejects new keys with
  `ErrCapacity` when full (B5, B18).
- HTTP hardening: `read_header_timeout`, `idle_timeout`, `max_header_bytes` and
  `max_body_bytes`, with 413 responses for oversized bodies (B16).
- `portcullis healthcheck`, so container health checks work on distroless images.
- Backend conformance suite that runs the same behaviour against memory and
  Redis (consume/deny, refill, rule change, TTL, read-after-write, concurrency,
  delete).

### Changed

- Go directive `1.26.0` with `toolchain go1.27.1`; dependencies upgraded, and
  `google.golang.org/grpc` pinned to a development build that clears
  GO-2026-6443.
- CI split into lint, govulncheck, build, unit, integration, e2e, benchmark
  smoke, manifest and container jobs.
- Readiness probes storage with `Ping` instead of looking up a fake key (B19).
- `Retry-After` never reports `0` for a sub-second wait (B10).
- Client-supplied `X-Request-ID` values are validated before being echoed (B21).
- The judgment controller keeps ticking in `mode: off`, so flipping the mode
  through `PUT /v1/admin/config/mode` takes effect without a restart (M4).
- Expired tier entries are swept rather than accumulating: the memory store
  prunes on a one-minute ticker and the Redis store reaps fields during the
  reads it already performs, using a compare-and-delete script so a
  concurrently refreshed entry is never dropped (H2).
- `PUT /v1/admin/tiers/{identity}` bounds the identity the same way the check
  path does, instead of writing an unbounded string to the shared store (L8).
- `judge_latency_seconds` and `DecisionRecord.latency_ms` measure the judge
  call alone; detection time is no longer attributed to the judge (M3).

### Fixed

- `Get`/status lookups failed for any Redis bucket that had been consumed (B1).
- `X-Forwarded-For` was trusted from any peer, allowing per-request bucket
  rotation and unbounded key growth (B2).
- A non-empty bypass header disabled rate limiting (B3).
- Unauthenticated reset and status endpoints (B4).
- Unbounded per-key mutex map in memory storage (B5).
- A cleanup race could delete a freshly refreshed bucket, resetting it to full
  (B6).
- Path-variation attacks bypassed per-route limits (B7).
- Existing memory buckets ignored rule changes, so dynamic tiers would not have
  applied (B11).
- Refill used the client clock in Redis mode, so replica clock skew distorted
  limits (B12).
- Decision metrics were never recorded and the HTTP/gRPC interceptors were never
  wired (B14).
- The container image could not build because the builder's Go version was older
  than the module's (B15).
- Slowloris exposure and an unbounded request body on `/v1/check` (B16).
- Shutdown timeout, version and storage backend were hardcoded or read from a
  raw environment variable (B17).
- The memory cleanup interval was set to the bucket TTL, letting expired entries
  linger (B18).
- Readiness used a fake limiter lookup (B19).
- Identifier and resource could collide in the composite key (B20).
- Request IDs were reflected without validation (B21).
- Custom rule names with uppercase letters never matched (B22).
- Docker Compose used an obsolete `version` key and an old Redis image (B24).
- `judgment.budget.max_input_tokens_per_day` never took effect and
  `judge_input_tokens_total` stayed at zero: nothing charged a judge's reported
  usage against the budget. Judges may now report usage through
  `judge.UsageReporter`, which the typesafe client implements and the
  controller charges after every call (H1).
- Decision records reported the mode captured at startup rather than the mode
  actually in force, so every record still read `shadow` after an operator
  flipped to enforce — the one field used to tell the two runs apart (M1).
- The blast-radius guardrail (G5) divided by a population counted once before
  the verdict loop, so a single cycle could escalate every suspect past
  `max_non_normal_fraction` and only notice on the next cycle (M2).
- Both tier stores grew without bound: expired entries were filtered on read
  but never removed, while `List` was called twice per detection cycle and
  every replica resynced the whole hash every ten seconds (H2).
- The gateway's `/ready` used a limiter lookup that memory storage can never
  fail, making readiness a constant 200 — the same pattern B19 fixed for
  `serve` mode (L1).
- A guardrail outcome that stayed at `normal` was audited with reason
  "no tier configuration", because a real deployment never configures a
  `normal` tier and the TTL lookup treats both cases alike (L2).
- `Gateway.Start` returned the first listener's error without shutting the
  other down, leaking a bound port for the life of the process (L7).
- A data race on `Rule.Period`: rules named in `ratelimit.rules` were
  normalized lazily inside `getRule`, on the request path, so their first
  concurrent hits wrote to shared configuration. Rules are now normalized once
  at construction and treated as immutable (L9).
- `TestAggregatePrefixes` was order-dependent and could observe a snapshot
  between an observation's two shard-locked writes (M7).

[Unreleased]: https://github.com/nshekhawat/portcullis/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/nshekhawat/portcullis/compare/v1.0.4...v2.0.0
[1.0.4]: https://github.com/nshekhawat/portcullis/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/nshekhawat/portcullis/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/nshekhawat/portcullis/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/nshekhawat/portcullis/compare/v0.1.3...v1.0.1
[0.1.3]: https://github.com/nshekhawat/portcullis/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/nshekhawat/portcullis/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/nshekhawat/portcullis/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/nshekhawat/portcullis/compare/v0.0.1...v0.1.0
