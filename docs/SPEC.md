# Portcullis — Implementation Spec

Deterministic rate limiting and exploit blocking, with a local model that
recognizes attackers.

This spec turns `github.com/nshekhawat/portcullis` into **Portcullis**. It is written for an AI coding agent (Claude Code, Codex, Cursor, Aider, etc.) working inside the repository. Put it at `docs/SPEC.md`, and point `CLAUDE.md` / `AGENTS.md` at it with one line: "Implement docs/SPEC.md phase by phase; follow §0 rules."

- **Spec version:** 2.0
- **Date:** 2026-12-25 (version 1.0: 2026-09-20)
- **Baseline commit:** `00b6fdd` on `main` (4 commits, ~7.7k lines of Go); for version 2.0, release v1.0.4

**What changed in 2.0.** The judgment plane no longer calls a remote model. Portcullis inspects every admitted request for exploit payloads and refuses them inline, and a small ONNX classifier inside the process scores requests after they have been answered. The remote judges, their budget and the fake judge server are gone. §1.2 and §5–§10 describe version 2.0. §2–§4 record the work of version 1.0 and are kept as history; where they mention TypeSafe or the static image, 2.0 replaced it.

---

## 0. Rules for the implementing agent

1. **Work phase by phase (§6).** Each phase ends with `make ci` green: build, `go vet`, golangci-lint, `go test -race ./...`. Commit at least once per phase, using Conventional Commits (`fix:`, `feat:`, `refactor:`, `build:`, `test:`, `docs:`).
2. **Bug fixes are test-first.** The bug list in §4 comes from a *static* review. The code was not compiled or run during the review, because no Go toolchain was available. For every bug:
   - Write the regression test.
   - Watch it fail on the old code.
   - Fix the code and watch the test pass.
   - If you cannot reproduce a bug, say so in the commit message, keep the test as a guard, and move on. Do not "fix" code that isn't broken.
3. **Keep the hot path clean.** Nothing in the request path may do network I/O to the judge, allocate per request for tier lookup, or block on the signals pipeline. See the performance budget in §5.9.
4. **The model never gets the final say.** All enforcement goes through code-level guardrails (§5.7). Never write code that lets a judge verdict bypass them.
5. **Don't invent interfaces.** Check the inputs and outputs of the model files and of ONNX Runtime against the files themselves, and pin what was checked by digest. If they disagree with §5.12, the files win; update §5.12 in the same PR.
6. **Record reality.** At the end, update §4's status column and §10's checklist to match what was actually done.
7. **Don't widen scope.** Anything marked *Stretch* is optional. Do not add dependencies beyond those listed in §3.2 and §5.12 without writing a justification in the PR description.

---

## 1. Context and design decision

### 1.1 What exists today

The service is a token-bucket rate limiter in Go with:
- HTTP (Gin) and gRPC check APIs
- memory and Redis (Lua) storage
- Gin middleware
- Prometheus metrics
- Kubernetes manifests

### 1.2 What we're adding, and why it's shaped this way

The goal is AI-assisted abuse decisions: scrapers, credential stuffing, scanners, L7 floods, retry storms, and AI attack agents such as ARTEX that work through an application at a human pace. The model is a local ONNX text classifier that gives one request a score.

**The model must not be in the request path.** The measured numbers (`docs/BENCHMARKS.md`) rule it out:

| Constraint | The model | Per-request requirement |
|---|---|---|
| Time | ~6 ms per request on one core | µs (token bucket) |
| Throughput | ~150 requests/s per core | 10k–1M rps during an attack |
| Accuracy on one request | flags 64% of attacks and 13% of awkward harmless requests | a refusal has to be right |

**Three decisions follow:**
- Payloads that are recognizable for certain are refused inline by deterministic rules (§5.13).
- The model scores requests after they have been answered, and only the accumulated risk of an identity counts (§5.12).
- The model's risk is not hard evidence. On its own it never leads to `block` (§5.7, G3).

**Architecture: three planes.**

```
            ┌──────────────────── DATA PLANE (µs, per request) ────────────────────┐
request ──► │ client-IP resolve → tier lookup (in-mem) → token bucket (tier-scaled) │
            │  → inspection (exploit payload → 403 in enforce mode)                 │ ──► upstream / decision
            │            ├──► signals.Record(observation)  [non-blocking, lossy]    │
            │            └──► scorer.Submit(request)       [non-blocking, lossy]    │
            └───────────────────────────────────────────────────────────────────────┘
                                        │ windows and model risk per identity
            ┌──────────── DETECTION PLANE (deterministic, every cycle) ─────────────┐
            │ aggregate → baseline → anomaly score → hard-evidence flags → top-N    │
            │ suspects → numbers converted to semantic buckets (code, not model)   │
            └───────────────────────────────────────────────────────────────────────┘
                                        │ ≤ 25 suspects / cycle
            ┌──────────── JUDGMENT PLANE (async, bounded, fail-static) ─────────────┐
            │ Judge (onnx | rules | mock) → verdict + confidence                    │
            │ → policy matrix → GUARDRAILS → tier store (TTL) → audit record        │
            └───────────────────────────────────────────────────────────────────────┘
```

**Positioning:** "Semantic triage for L7 abuse — deterministic enforcement, model-assisted policy tiers." Portcullis does **not** claim to stop volumetric L3/L4 DDoS; that belongs at upstream scrubbing.

---

## 2. Rename to Portcullis

A portcullis is a castle gate that drops instantly (the data plane). A gatekeeper decides how far to lower it (the judgment plane). Its positions map directly onto enforcement tiers.

Before renaming, check that the name is free on GitHub, pkg.go.dev, and Docker Hub. Fallback names, in order: `reflexgate`, `amygdala`.

| Item | Old | New |
|---|---|---|
| Repo | `nshekhawat/rate-limiter-go` | `nshekhawat/portcullis` (GitHub rename keeps redirects) |
| Module path | `github.com/nshekhawat/portcullis` | `github.com/nshekhawat/portcullis` |
| Binary | `ratelimiter` | `portcullis` (subcommands: `serve`, `gateway`, `version`) |
| Main package | `cmd/ratelimiter` | `cmd/portcullis` |
| Env prefix | `RATE_LIMITER_` | `PORTCULLIS_`. Still read `RATE_LIMITER_*` for one minor release and log a deprecation warning once. |
| Proto package | `ratelimiter` | `portcullis.v1` (`api/proto/portcullis/v1/portcullis.proto`) |
| Metrics namespace | `ratelimiter_` | `portcullis_` |
| Redis key prefix default | `ratelimit:` | `pc:` |
| Config search path | `/etc/rate-limiter` | `/etc/portcullis` |
| Image | `rate-limiter:latest` | `ghcr.io/nshekhawat/portcullis:<version>` |

**Mechanics:**
1. Run `go mod edit -module github.com/nshekhawat/portcullis`.
2. Rewrite import paths repo-wide.
3. Regenerate the protos.
4. Update the k8s manifests, Dockerfile, compose file, Makefile, workflows, README, and `.golangci.yaml` (`local-prefixes`).

---

## 3. Toolchain, dependencies, CI, and container

### 3.1 Go version

`go.mod` currently declares `go 1.25.4`. Go supports the two most recent major releases. As of 2026-09-20 those are **1.27** (latest tag `go1.27.1`) and 1.26 (`go1.26.8`), so 1.25 is out of support.

Set:
```
go 1.26.0
toolchain go1.27.1
```
In CI, use `go-version-file: go.mod`. Also test against 1.26.x in a matrix.

### 3.2 Module upgrades

The targets below are the latest tags observed on 2026-09-20. First run `go get -u ./... && go mod tidy`, then `govulncheck ./...`. If newer patch versions exist, take them.

| Module | Current | Target |
|---|---|---|
| github.com/gin-gonic/gin | v1.11.0 | v1.12.0 |
| google.golang.org/grpc | v1.77.0 | v1.84.0 |
| github.com/redis/go-redis/v9 | v9.17.1 | v9.22.0 |
| github.com/prometheus/client_golang | v1.23.2 | v1.24.1 |
| github.com/spf13/viper | v1.21.0 | v1.21.0 (already current) |
| github.com/stretchr/testify | v1.11.1 | v1.12.1 |
| github.com/testcontainers/testcontainers-go (+ modules/redis) | v0.40.0 | v0.44.0 |
| go.uber.org/zap | v1.27.1 | v1.28.0 |
| google.golang.org/protobuf | v1.36.10 | v1.36.12 (regenerate `*.pb.go` with matching protoc-gen-go) |
| golangci-lint | v2.13.2 | v2.15.0 |

**New dependencies (allowed):** none are required. Use only the standard library for the TypeSafe client, reverse proxy, circuit breaker, and CLI (`flag`). Do not add cobra, resty, or gobreaker.

### 3.3 CI (`.github/workflows/ci.yaml`)

- Actions: `actions/checkout@v7`, `actions/setup-go@v7` (with its built-in cache; drop `actions/cache`), `golangci/golangci-lint-action@v9`, `codecov/codecov-action@v7`.
- Add jobs:
  - `govulncheck` (`golang.org/x/vuln/cmd/govulncheck@v1.8.0`)
  - `test-short` (`go test -race -short ./...`)
  - `test-integration` (Redis via testcontainers)
  - `e2e` (`go test -tags e2e ./test/e2e/...`)
  - `bench-smoke` (`go test -run '^$' -bench . -benchtime 100x ./internal/...`, which only has to compile and run)
- `release.yaml`: same action bumps. Also build and push the multi-arch image to GHCR using `docker/build-push-action` with `--build-arg VERSION`.

### 3.4 Container

- **Builder:** `golang:1.27-alpine`. The current `golang:1.23-alpine` cannot build a `go 1.25.4` module because official images set `GOTOOLCHAIN=local`. See bug B15.
- **Final image:** `gcr.io/distroless/static-debian12:nonroot`, or `alpine:3.24` if a shell is needed for the healthcheck.
- **Healthcheck:** use a `portcullis healthcheck` subcommand (HTTP GET to `/health`, exit 0/1) instead of `wget`, so it works on distroless.
- **Version stamping:** `-ldflags "-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)"`.
- **Compose:** remove the obsolete `version:` key. Use `redis:8.10-alpine` (latest tag seen: 8.10.2). Require **Redis ≥ 7** (see B12).

---

## 4. Bugs and issues in the current code

Severity: **C** = critical, **H** = high, **M** = medium, **L** = low. Every row needs a regression test, named in the Test column. Fix in the order listed.

| ID | Sev | Location | Problem | Fix | Test | Status |
|---|---|---|---|---|---|---|
| B1 | C | `storage/redis.go` | The Lua `CheckAndConsume` stores `"tokens:ns"` strings, but `Get()` expects JSON. `GetLimitInfo`, `/v1/status`, and gRPC `GetLimitStatus` therefore fail for any key that has been consumed in Redis mode. Existing tests never call Get after CheckAndConsume. | Store buckets as a Redis **hash** (`t`, `ts`, `c`, `r`) in the new script (§5.10). `Get()` uses `HGETALL`. If `TYPE key == string` (legacy format), the script `DEL`s the key and starts a fresh bucket. | `TestRedis_GetAfterConsume`, `TestRedis_LegacyStringKeyMigrates` | ✅ |
| B2 | C | `ratelimiter.ExtractIPFromRequest`, all middleware, whitelist | The first `X-Forwarded-For` entry is trusted unconditionally. Any client can rotate XFF to get a fresh bucket per request, which bypasses per-IP limits entirely. Combined with B5, it also grows memory without bound. | Add `server.trusted_proxies` (CIDR list, default empty = trust none). Resolve with `ClientIP(remoteAddr, xffHeaders, trusted)` (§5.2). Call `gin.Engine.SetTrustedProxies` so `c.ClientIP()` in logs agrees. | `TestClientIP_*` table (spoof from untrusted peer, chain via trusted proxies, IPv6, IPv4-mapped, garbage), `FuzzClientIP` | ✅ |
| B3 | C | `middleware.WhitelistMiddleware` | Any request with a non-empty bypass header skips rate limiting, so `X-Bypass-RateLimit: 1` disables the limiter. | Bypass only when the header value matches a configured secret (`subtle.ConstantTimeCompare`). Secrets come from env/file, never YAML plaintext. Accept a list to allow rotation. If no secret is set, bypass headers are ignored. Also wire `EnableBypass`/`BypassHeaders`, which are currently dead config. | `TestBypass_RequiresSecret`, `TestBypass_DisabledWithoutSecret` | ✅ |
| B4 | H | `server/http.go`, `server/grpc.go` | `/v1/reset`, `/v1/status`, and gRPC `ResetLimit`/`GetLimitStatus` have no authentication. gRPC reflection is on by default. `CORSMiddleware` allows `*`. | Split the routers into public `/v1/check` and admin `/v1/admin/*`, with a bearer-token middleware and matching gRPC interceptor (tokens from `PORTCULLIS_ADMIN_TOKENS`, constant-time compare). Keep old routes as aliases behind auth for one release. Make reflection default `false`. Never apply CORS to admin routes. | `TestAdmin_Unauthorized401`, `TestAdmin_Authorized`, `TestGRPC_AdminInterceptor` | ✅ |
| B5 | H | `storage/memory.go` | The `locks` `sync.Map` is never pruned: one mutex per unique key, forever. Under key churn (such as B2 spoofing) this exhausts memory. | Replace per-key locks with **4096 striped mutexes** (`fnv64a(key) & 4095`). Add `memory.max_keys` (default 1,000,000). When over the cap, evict expired entries first, then reject new keys with `ErrCapacity`. The limiter maps that error to *deny*, not allow, and exposes it as a metric. | `TestMemory_LockMapBounded` (100k keys, heap check), `TestMemory_MaxKeysRejects` | ✅ |
| B6 | H | `memory.cleanup`, `memory.Get` | TOCTOU race: cleanup checks expiry on the old entry, `CheckAndConsume` stores a fresh entry, then cleanup `Delete(key)` removes the fresh one. The bucket resets to full, which is a limit bypass. | Use `sync.Map.CompareAndDelete(key, oldEntry)` in both places. Inject a `clock` interface for tests. | `TestMemory_CleanupDoesNotDeleteFreshEntry` (fake clock + hooks), run with `-race` | ✅ |
| B7 | H | `middleware.RateLimitMiddleware` default `ResourceFunc` | The default resource is the raw `URL.Path`, so every distinct path gets its own bucket. Attackers vary paths (`/a1`, `/a2`, …) to bypass limits, and key cardinality is unbounded. | Default to `c.FullPath()`, the route template. If no route matched, use `"__unmatched__"`. | `TestMiddleware_PathVariationSharesBucket` | ✅ |
| B8 | M | `Rule.Period`, `Rule.BurstSize` | Both fields are parsed and ignored. `refill_rate` is used as tokens/second, but examples show `refill_rate: 10, period: 1m`, which implies 10/min. The limit is 60× looser than the config reads. | Define `refill_rate` as tokens per `period` (default `1s`), so effective rate/s = `refill_rate / period.Seconds()`. Remove `burst_size`: `capacity` *is* the burst. Accept it with a deprecation warning, and fail validation if it disagrees with capacity. Validation: `capacity ≥ 1`, `refill_rate > 0`, `period > 0`. **Breaking:** add to CHANGELOG. | `TestRule_RefillPerPeriod`, `TestConfig_BurstSizeDeprecated` | ✅ |
| B9 | M | `AllowWithRule`, `checkHandler`, gRPC `CheckRateLimit` | `tokens` has no upper bound. A request with `tokens > capacity` can never succeed, yet it returns a finite `RetryAfter`. | Validate `1 ≤ tokens ≤ capacity`. Return HTTP 400 / gRPC `InvalidArgument` otherwise. `RetryAfter` is only set when the request can eventually succeed. | `TestCheck_TokensAboveCapacity400`, `TestGRPC_TokensAboveCapacity` | ✅ |
| B10 | M | middleware, HTTP and gRPC handlers | `int64(RetryAfter.Seconds())` truncates sub-second waits to 0, so a 429 is sent with `Retry-After: 0`. | Add `retryAfterSeconds(d) = max(1, ceil(d.Seconds()))` when denied. | `TestRetryAfter_SubSecondRoundsUpTo1` | ✅ |
| B11 | M | `memory.CheckAndConsume` | Existing keys keep their *stored* capacity and refill rate, ignoring the rule passed in. Redis uses the passed args. The backends behave differently, and dynamic tiers (§5.5) wouldn't work in memory mode. | Always use the passed `capacity`/`refillRate`, and clamp stored tokens to the new capacity. | `TestMemory_RuleChangeAppliesImmediately` (shared with Redis via backend conformance suite) | ✅ |
| B12 | M | `redis.go` Lua | Refill uses the *client* wall clock (`time.Now()` passed as ARGV), so clock skew across replicas skews refill. Nanoseconds stored as Lua doubles lose precision. | Use `redis.call('TIME')` inside the script, in microseconds (fits in 2^53). This requires Redis ≥ 7, where effects replication is the default. | `TestRedis_UsesServerTime` (pass a wildly wrong client time → no effect) | ✅ |
| B13 | M | `redis.go`, `cmd/main.go` | go-redis retries can re-run `EVALSHA` after a timeout, which double-consumes tokens (the script isn't idempotent). `main` also never passes `MaxRetries` from config. | Set `MaxRetries: -1` (no retries) on the client used for the script path. Pass the remaining config fields through. A timeout is an error, and the error policy decides what happens (§5.1 `on_storage_error`). | `TestRedis_NoRetryOnScript` (toxiproxy optional; otherwise assert options) | ✅ |
| B14 | M | `internal/metrics` | The README advertises metrics that are never recorded: `HTTPMiddleware` and `UnaryServerInterceptor` are never wired, and `RecordRateLimitDecision` is never called. Allowed/denied/tokens counters stay at zero. | Wire both. Inject a `DecisionObserver` interface into the limiter (avoiding an import cycle) and record decisions. Never use identifier as a label. Put the `resource` label through an allowlist of configured rule names plus `other`. | `TestMetrics_DecisionCountersIncrement`, `TestMetrics_NoIdentifierLabel` | ✅ |
| B15 | M | `Dockerfile` | `golang:1.23-alpine` builder vs `go 1.25.4` in go.mod means the build fails. This is likely why commit `809b385` removed the docker build from CI. | See §3.4, and restore the image build in CI. | CI `docker build` job | ✅ |
| B16 | M | `server/http.go` | No `ReadHeaderTimeout`, `IdleTimeout`, or `MaxHeaderBytes` (slowloris exposure, gosec G112), and no request body limit on `/v1/check`. That's a DoS hole in an anti-abuse tool. | `ReadHeaderTimeout 5s`, `IdleTimeout 60s`, `MaxHeaderBytes 64KiB`, `http.MaxBytesReader(8KiB)` on JSON endpoints. All configurable. | `TestHTTP_BodyTooLarge413`, `TestHTTP_ServerTimeoutsSet` | ✅ |
| B17 | L | `cmd/main.go` | Shutdown timeout is hardcoded to 30s (config ignored). Version is hardcoded to `"1.0.0"`. Backend selection reads a raw env var rather than config. | Use `server.shutdown_timeout`, ldflags version, and a `storage.backend: memory\|redis` config key (still honor the old env var for one release). | `TestConfig_StorageBackend` | ✅ |
| B18 | L | `cmd/main.go` → `NewMemoryStorage(cfg.RateLimit.TTL)` | The cleanup interval is set to the bucket TTL (1h), so expired entries linger up to 2h. | Add `memory.cleanup_interval`, default `1m`. | `TestConfig_MemoryCleanupInterval` | ✅ |
| B19 | L | `readyHandler` | Readiness does a limiter lookup on a fake key instead of pinging storage. | Use `store.Ping(ctx)`. | `TestReady_UsesPing` | ✅ |
| B20 | L | `NewRateLimiter` key extractor | Keys collide when the identifier contains `:`: `("a:b","")` and `("a","b")` both produce `pfx:a:b`. | Join with `\x1f` (unit separator), or length-prefix the parts. Validate identifier length ≤ 256 and resource length ≤ 128. | `TestKey_NoCollision` | ✅ |
| B21 | L | `requestIDMiddleware` | Client `X-Request-ID` is reflected with no length or charset limit (log injection and bloat). | Accept `^[A-Za-z0-9._-]{1,128}$`, otherwise generate a new ID (UUIDv7-style via `crypto/rand` + time, stdlib only). | `TestRequestID_Sanitized` | ✅ |
| B22 | L | config `custom_rules` | Viper lowercases map keys, so custom rules with uppercase names never match lookups. | Lowercase the resource in `getRule` and document it, or validate that names are lowercase. | `TestConfig_CustomRuleCaseInsensitive` | ✅ |
| B23 | L | `ratelimiter/tokenbucket.go` | `TokenBucket` is unused by the storage backends, which duplicate its logic. | Extract a pure `refill(state, capacity, ratePerSec, now) state` function used by memory storage (Redis mirrors it in Lua). Delete `TokenBucket` or keep it as a thin wrapper. The conformance suite asserts parity. | `TestRefill_Pure` table, backend conformance suite | ✅ |
| B24 | L | `docker-compose.yaml`, k8s | Obsolete compose `version:` key. `redis:7-alpine`. k8s image `rate-limiter:latest` + `IfNotPresent`. | See §3.4. Pin image by version in the k8s kustomization. | lint / `kubectl kustomize` in CI | ✅ |

**Verification status (2026-09-20).** Every row above is implemented and has the
named regression test, which passes under `go test -race ./...`. The bug list was
produced by a static review; the two entries whose *literal* symptom could not be
reproduced as written are noted here rather than silently marked fixed:

- **B6** (cleanup TOCTOU) is a real race but not deterministically triggerable
  from a test, so `TestMemory_CleanupDoesNotDeleteFreshEntry` uses the
  `betweenExpiryCheckAndDelete` hook to interleave the refresh at exactly the
  point the race window opens. It fails against a plain `Delete` and passes
  against `CompareAndDelete`.
- **B12** (client wall clock) cannot be reproduced by passing a wrong time,
  because the parameter no longer exists: the script reads `redis.call('TIME')`
  and the Go API takes no timestamp. `TestRedis_UsesServerTime` therefore pins
  the observable property instead — the stored `ts` equals the server's own
  `TIME`, and `ConsumeResult.LastRefillTime` agrees.

**Backend conformance suite (new):** `internal/storage/conformance_test.go`. One suite runs against both memory and Redis (Redis via testcontainers, skipped with `-short`) and must cover:
- consume and deny
- refill over time (injectable clock for memory; `TIME` for Redis, using sleeps ≥ 50ms with tolerance)
- rule change mid-stream (B11)
- TTL expiry
- `Get` after consume (B1)
- concurrency: 1000 goroutines × 1 token against capacity 100 → exactly 100 allowed
- delete

---

## 5. New feature: signals, tiers, and the judgment plane

### 5.1 Configuration (additions to `config.yaml`)

```yaml
server:
  http_port: 8080
  grpc_port: 9090
  trusted_proxies: []            # CIDRs, e.g. ["10.0.0.0/8"]; empty = trust nobody (use RemoteAddr)
  read_header_timeout: 5s
  idle_timeout: 60s
  max_header_bytes: 65536
  max_body_bytes: 8192
  shutdown_timeout: 30s
  grpc_reflection: false

admin:
  tokens_env: PORTCULLIS_ADMIN_TOKENS   # comma-separated bearer tokens

storage:
  backend: memory                # memory | redis
  on_storage_error: deny         # deny | allow  (fail-closed default for a security tool)
memory:
  cleanup_interval: 1m
  max_keys: 1000000

ratelimit:
  key_prefix: "pc:"
  ttl: 1h
  default_rule: { name: default, capacity: 100, refill_rate: 100, period: 1m }
  rules:
    login: { capacity: 10, refill_rate: 10, period: 1m }
  bypass:
    enabled: false
    header: X-Portcullis-Bypass
    secrets_env: PORTCULLIS_BYPASS_SECRETS

inspection:
  enabled: true
  max_body_bytes: 8192           # textual bodies only; -1 leaves bodies alone
  exempt_paths: []               # path prefixes that legitimately accept code or queries

signals:
  enabled: true
  buffer: 65536                  # channel size; overflow drops (counted)
  window: 60s                    # 10 sub-buckets of 6s
  max_identities: 200000         # LRU-evict lowest-activity beyond this
  sampled_paths_per_identity: 8
  aggregate_prefixes: true       # also track IPv4 /24 and IPv6 /48

detection:
  interval: 10s
  max_suspects: 25               # per cycle
  min_score: 3.0
  min_requests: 20               # ignore identities with too little data
  hard_evidence:
    rps_ceiling: 50              # sustained rps over window → "rate_over_hard_ceiling"
    auth_fail_ratio: 0.8         # with ≥ 10 auth attempts
    exploit_requests: 3          # requests carrying an exploit payload
    scanner_paths_file: ""       # optional override; built-in list otherwise

judgment:
  mode: shadow                   # off | shadow | enforce
  judge: onnx                    # onnx (local model and rules) | rules | mock
  fallback_judge: rules          # used while primary circuit is open; "" = none
  timeout: 2s
  circuit_breaker: { failures: 3, open_for: 30s }
  model:                         # the request classifier behind "judge: onnx" (§5.12)
    dir: ""                      # empty: portcullis/model in the user's cache directory
    precision: default           # default | int8
    library: ""                  # ONNX Runtime library; empty: the one in dir, or else the system's
    auto_pull: false             # download missing files at startup
    source: ""                   # mirror to download from; digests still apply
    workers: 1                   # requests scored at once == CPU cores the model may use
    threshold: 2.0               # score from which a request is suspicious
  policy:                         # label → [ {min_confidence, tier} ...] highest first
    legitimate_burst:      [ { min_confidence: 0.0,  tier: normal } ]
    benign_crawler:        [ { min_confidence: 0.0,  tier: normal } ]
    misbehaving_client:    [ { min_confidence: 0.75, tier: throttle }, { min_confidence: 0.0, tier: watch } ]
    scraper:               [ { min_confidence: 0.8,  tier: throttle }, { min_confidence: 0.6, tier: watch } ]
    credential_stuffing:   [ { min_confidence: 0.85, tier: strict },   { min_confidence: 0.6, tier: throttle } ]
    vulnerability_scanner: [ { min_confidence: 0.85, tier: block },    { min_confidence: 0.6, tier: strict } ]
    api_enumeration:       [ { min_confidence: 0.8,  tier: strict },   { min_confidence: 0.6, tier: throttle } ]
    l7_flood:              [ { min_confidence: 0.8,  tier: block },    { min_confidence: 0.6, tier: strict } ]
  min_confidence_to_act: 0.6     # below → at most "watch"
  tiers:
    watch:    { multiplier: 1.0,  ttl: 10m }
    throttle: { multiplier: 0.25, ttl: 15m }
    strict:   { multiplier: 0.05, ttl: 30m }
    block:    { multiplier: 0.0,  ttl: 60m, status: 429 }
  guardrails:
    allowlist: ["127.0.0.1/32"]  # CIDRs or identities; never escalated
    block_min_confidence: 0.9
    block_requires_hard_evidence: true
    max_new_blocks_per_cycle: 5
    max_non_normal_fraction: 0.02
    max_ttl: 24h
  audit:
    ring_size: 2000
    log: true                    # structured zap line per decision
```

Every field needs validation, defaults, and a table test in `config_test.go`.

### 5.2 Client IP resolution (`internal/netx`)

```go
// ClientIP returns the originating client address.
// If the direct peer is not a trusted proxy, XFF is ignored entirely.
// Otherwise walk all X-Forwarded-For hops right→left, skipping trusted proxies;
// the first untrusted hop is the client. Invalid hop → return the last valid
// untrusted address seen, else the peer. IPv4-mapped IPv6 is unmapped.
func ClientIP(remoteAddr string, xff []string, trusted []netip.Prefix) netip.Addr

// Identity derives the rate-limit identity: explicit identifier > API key > IP.
// PrefixOf(ip) returns the /24 (v4) or /48 (v6) aggregate.
func PrefixOf(ip netip.Addr) netip.Prefix
```

### 5.3 Signals (`internal/signals`)

```go
type Observation struct {
	Identity  string    // rate-limit identity (IP / API key / identifier)
	Route     string    // route template or resource
	Path      string    // raw path, truncated to 128 bytes (only used for sampling)
	Method    string
	Status    int       // 0 when unknown (service mode without report)
	UAFamily  UAFamily  // computed by code: browser|curl|python|go|java|headless|bot_declared|empty|other
	Allowed   bool
	Threat    Threat    // what inspection found: none|suspicious|probe|exploit|tool (§5.13)
	At        time.Time
}

type Recorder interface{ Record(Observation) } // MUST NOT block; drop + count on full buffer

type Aggregator interface {
	Recorder
	Snapshot(now time.Time) []IdentityWindow // copies; safe to use off the hot path
	Tracked() int
}
```

**`IdentityWindow`** holds, over the configured window:
- counts: total, allowed, denied
- status classes: 2xx, 3xx, 401/403, 404, other 4xx, 5xx
- distinct routes (capped at 64)
- reservoir-sampled raw paths (N=8)
- method mix and UA family mix
- requests per threat level found by inspection
- inter-arrival mean and variance (Welford), giving the coefficient of variation
- first-seen and last-seen times

**Memory bound:** use sharded maps (256 shards). Evict by LRU plus lowest activity beyond `max_identities`. Test at 1M observations/sec synthetic load with a heap ceiling.

**Sources of observations:**
- **Gateway mode and Gin middleware:** record *after* `c.Next()` so the status code is known.
- **Service mode (`/v1/check`, gRPC):** `CheckRequest` gains optional `attributes {path, method, user_agent}`. A new `POST /v1/report` and `Report` RPC let callers `{identifier, resource, status}` report the upstream status after the fact. Both are optional, and detection degrades gracefully without status codes.

### 5.4 Detection (`internal/detect`)

1. **Baseline.** Track global per-identity rps with a rolling median and MAD, updated each cycle with an EWMA.
2. **Score.** The score is a weighted, capped sum of these features, each clamped to [0, 5]:
   - rps robust z-score
   - denied ratio
   - auth-fail ratio (only when auth attempts ≥ 10)
   - 404 ratio
   - route diversity (for scrapers and enumeration)
   - low inter-arrival CV (machine-like regularity)
   - 5xx-driven repeats (retry storm)
   - exploit payloads
   - the model's risk (§5.12)

   Weights live in code constants with a unit test per feature. Identities on the allowlist are skipped, and so are those with `requests < min_requests`, unless they sent `exploit_requests` payloads, announced an attack tool, or have a model risk ≥ 0.6.
3. **Hard-evidence flags.** These are deterministic and are the *only* thing that can unlock `block`:
   - `rate_over_hard_ceiling`
   - `auth_fail_ratio_high`
   - `scanner_paths`: the path sample matches a built-in list such as `/.env`, `/.git/`, `/wp-login.php`, `/wp-admin`, `/phpmyadmin`, `/server-status`, `/actuator`, `/.aws/`, `/config.json`, `/vendor/phpunit`, and `/cgi-bin/`
   - `prefix_campaign`: ≥ 5 suspects share a /24 or /48
   - `exploit_payload`: ≥ `exploit_requests` requests carried an exploit payload
   - `attack_tool`: a request announced an attack framework
   - `path_brute_force`: ≥ 30 misses over ≥ 25 routes, at least 70% of all requests
   - `id_enumeration`: ≥ 20 numeric ids of one endpoint, at least 60% of the routes, with at least 30% of the requests rejected

   The model's risk is not one of them.
4. **Candidate selection.** Take the top `max_suspects` by score with `score ≥ min_score`, excluding identities whose current tier is manual.
5. **Semantic bucketing.** Code converts numbers into words, which is what the rules judge and the audit trail use.

| Feature | Buckets |
|---|---|
| request rate vs baseline | `idle`, `low`, `typical`, `elevated`, `high`, `extreme` |
| ratios (denied, auth-fail, 404, 5xx) | `none`, `low`, `moderate`, `high`, `nearly_all` |
| timing regularity (CV) | `machine_like_regular`, `somewhat_regular`, `human_like_irregular` |
| route diversity | `single_route`, `few_routes`, `many_routes`, `enumerating` |
| methods | e.g. `mostly_GET`, `mostly_POST_to_login` |
| client family | UAFamily value |

```go
type Suspect struct {
	SuspectID string            // opaque "s00".."s24", the handle a verdict refers to
	Identity  string            // never leaves the process
	Score     float64
	Evidence  []string          // hard-evidence flag names
	Risk      float64           // the model's risk, 0..1; a reason to look closer, not evidence
	Features  SemanticFeatures  // bucketed strings only + sampled_paths
}
```

### 5.5 Tiers (`internal/policy`)

```go
type Tier uint8 // normal < watch < throttle < strict < block

type TierEntry struct {
	Tier       Tier
	Until      time.Time
	Source     string // "judge:<name>" | "manual" | "hard_evidence"
	DecisionID string
}

type TierStore interface {
	Lookup(identity string, now time.Time) (TierEntry, bool) // hot path: in-memory, zero alloc, no I/O
	Set(ctx context.Context, identity string, e TierEntry) error
	Delete(ctx context.Context, identity string) error
	List(ctx context.Context) (map[string]TierEntry, error)
}
```

**Implementations:**
- `memoryTierStore`: `sync.Map` plus expiry.
- `redisTierStore`: Redis hash `pc:tiers` (field = identity, value = JSON). The data plane still reads from a local in-memory mirror, kept current by:
  - pub/sub on `pc:tiers:events` for immediate propagation
  - a full resync every 10s as a safety net

**Hot-path application in the limiter:**
1. `entry := tiers.Lookup(identity)`.
2. `block` → deny immediately with `Retry-After = until - now` and the configured status. Count it, and never touch storage.
3. Otherwise, `effectiveCapacity = max(1, floor(capacity × multiplier))` and `effectiveRate = rate × multiplier`, with a minimum of `rate × 0.01`.
4. The storage call receives the effective values. This depends on the B11 fix.
5. `watch` changes nothing except a metric label.

**Manual overrides:**
- `PUT /v1/admin/tiers/{identity}` with `{tier, ttl, reason}`.
- `DELETE /v1/admin/tiers/{identity}`.
- gRPC `AdminService`: `SetTier`, `ClearTier`, `ListTiers`, `ListDecisions`.
- Manual entries always win over judge entries.

### 5.6 Judges (`internal/judge`)

```go
type Label string // legitimate_burst | benign_crawler | misbehaving_client | scraper |
                  // credential_stuffing | vulnerability_scanner | api_enumeration | l7_flood

type Verdict struct {
	SuspectID     string
	Label         Label
	Confidence    float64            // judge-reported confidence [0,1]
	Probabilities map[Label]float64
	Judge, Model  string
}

type Judge interface {
	Name() string
	Judge(ctx context.Context, suspects []Suspect) ([]Verdict, error) // partial results allowed
}
```

**Labels.** All judges share this closed set:

| Label | Meaning |
|---|---|
| `legitimate_burst` | A short spike from an otherwise normal client: human-like irregular timing, mostly successful responses, few routes, no auth failures. |
| `benign_crawler` | A declared crawler or monitoring client: regular timing, polite rate, successful GETs, no auth attempts, no sensitive paths. |
| `misbehaving_client` | A legitimate integration stuck in a loop: repeats the same route rapidly, often after server errors (5xx) or rate-limit denials, no scanning or auth abuse. |
| `scraper` | Systematic content harvesting: many distinct content routes, sequential or enumerating paths, machine-like regular timing, mostly GET. |
| `credential_stuffing` | Repeated login or token attempts with a high share of 401/403 failures, often POST to an auth route, possibly spread across related addresses. |
| `vulnerability_scanner` | Probing for sensitive or non-existent files and admin panels: many 404s, paths like configuration files, version control folders, or CMS admin pages. |
| `api_enumeration` | Walking object identifiers or parameters on API routes to discover data: many distinct API routes or IDs, high 404 or 403 share. |
| `l7_flood` | High-volume request flood intended to exhaust capacity: extreme request rate, very regular timing, few routes, heavy denials. |

**1. `onnx` judge** (default). It asks the rules judge and takes the model's risk, and reports whichever is more certain per suspect. A risk becomes the confidence of `vulnerability_scanner`, because that is the one behavior the model recognizes. It never waits for the model: the risk is already there. It returns an error, which counts against the breaker, once the model has failed three times in a row.

**2. `rules` judge** (deterministic; also the fallback). It maps buckets plus evidence to a label, with fixed confidences:
- `exploit_payload` or `attack_tool` → `vulnerability_scanner` @ 0.95
- `scanner_paths` evidence → `vulnerability_scanner` @ 0.9
- `auth_fail_ratio_high` → `credential_stuffing` @ 0.85
- `rate_over_hard_ceiling` with `few_routes` → `l7_flood` @ 0.85
- `id_enumeration` → `api_enumeration` @ 0.8
- `path_brute_force` → `vulnerability_scanner` @ 0.85
- `enumerating` with `machine_like_regular` and `mostly_GET` → `scraper` @ 0.75
- high 5xx with `single_route` → `misbehaving_client` @ 0.75
- a declared bot without evidence or failed logins → `benign_crawler` @ 0.6
- otherwise → `legitimate_burst` @ 0.5

Keep the rules table-driven and fully unit-tested.

**3. `mock` judge.** In-process, scripted verdicts for unit tests.

The names `typesafe`, `systemone` and `openai` from version 1.x fail startup with a message that says what to use instead.

### 5.7 Controller and guardrails (`internal/controller`)

Each `detection.interval`:

```
1  snapshot := aggregator.Snapshot(now); add the model's risk per identity
2  suspects := detector.Select(snapshot, tiers)
3  if len(suspects)==0 → return
4  judge := breaker.Open() ? fallback : primary           (nil → return; fail-static)
5  ctx, cancel := context.WithTimeout(parent, judgment.timeout)
6  verdicts, err := judge.Judge(ctx, suspects); breaker.Record(err)
7  for each verdict: proposed := policy.Map(label, confidence)
8      applied, reason := guardrails.Apply(suspect, verdict, proposed, currentTier)
9      record DecisionRecord{…}; if mode==enforce && applied != current → tiers.Set(...)
```

**Early cycles.** In enforce mode a cycle also runs shortly after an exploit payload was refused or an identity became a suspect: after 100 ms, so that the observation is in, and at least 1 s after the previous cycle. An early cycle uses what is left of the interval's G5 allowance and does not feed the baseline.

The **circuit breaker** is in-house, about 60 lines, with closed, open, and half-open states. It trips after `failures` consecutive errors or timeouts and stays open for `open_for`. Half-open sends one probe cycle.

**Guardrails.** These are pure functions, and each one gets its own test:

| ID | Rule |
|---|---|
| G1 | Allowlisted identity or CIDR → `normal`, always. |
| G2 | Escalate by at most **one tier per cycle**, unless hard evidence is present. |
| G3 | `block` requires `mode=enforce`, **and** hard evidence, **and** confidence ≥ `block_min_confidence`. Otherwise cap at `strict`. |
| G4 | Every entry gets a TTL from the tier config, capped at `max_ttl`. The judge never sets TTLs. |
| G5 | Blast radius: at most `max_new_blocks_per_cycle` per interval, early cycles included. If the non-normal share of the *other* active identities is > `max_non_normal_fraction`, stop escalating this cycle and increment `guardrail_trips_total{guardrail="G5_blast_radius"}`. (Version 1.0 counted the suspect itself, so on a site with fewer than 50 clients a single attacker could not climb past its first tier.) |
| G6 | Manual entries are never overridden or shortened by judge output. |
| G7 | Confidence < `min_confidence_to_act` → at most `watch`. |
| G8 | Judge error or timeout → no tier changes (fail-static). Existing tiers expire naturally. |
| G9 | Judge verdicts never de-escalate an active tier. De-escalation only happens by TTL expiry or manual action. |
| G10 | In `shadow` mode, compute and audit everything but never call `tiers.Set`. |

The **`DecisionRecord`** holds: `id`, `at`, `identity` (full in memory and the admin API; SHA-256 prefix in logs), `suspect_id`, `score`, `evidence`, `features`, `judge`, `model`, `label`, `confidence`, `model_risk`, `proposed_tier`, `applied_tier`, `previous_tier`, `guardrails_applied []string`, `mode`, and `latency_ms`. It is stored in a ring buffer and exposed at `GET /v1/admin/decisions?limit=&identity=&label=`.

### 5.8 Gateway mode (`portcullis gateway`)

A reverse proxy built on `httputil.ReverseProxy` with a `Rewrite` func, fronting `--upstream http://app:3000`. The request pipeline is the same Gin middleware: resolve the client IP, look up the tier, check the limit, inspect, proxy, then record the observation with the upstream status and hand the request to the scorer.

Flags and config:
- `--listen :8000`
- `--upstream`
- per-route rules via `ratelimit.rules` matched on a path-prefix table (`gateway.routes: [{prefix: /login, rule: login}]`)

Health and admin endpoints live on a separate port (`:8081`), so they are never proxied.

`portcullis serve` keeps the current service mode (HTTP and gRPC check APIs) with signals from `attributes` and `/v1/report`.

### 5.9 Performance budget (enforced by benchmarks)

| Benchmark | Budget |
|---|---|
| `BenchmarkTierLookup` | ≤ 50 ns/op, **0 allocs** |
| `BenchmarkRecorderRecord` (buffer not full / full) | ≤ 150 ns/op, 0 allocs, never blocks |
| `BenchmarkMiddleware_Memory` (judgment on vs off) | added overhead ≤ 1 µs/op p50 |
| `BenchmarkInspect` (ordinary requests) | ≤ 5 µs/op |
| `BenchmarkInspect_Hostile` (worst input found, 8 KiB) | ≤ 5 ms/op |
| `BenchmarkText` + `BenchmarkSubmit` (hand a request to the scorer) | ≤ 1 µs/op, never blocks |
| `BenchmarkDetectorSelect` (100k identities) | ≤ 50 ms per cycle |

The CI `bench-smoke` job only checks that the benchmarks compile and run. Record baselines in `docs/BENCHMARKS.md` from a developer machine, including the CPU model and Go version.

### 5.10 Redis bucket script (replaces the current script; fixes B1, B12)

```lua
-- KEYS[1]=bucket  ARGV: cost, capacity, rate_per_sec, ttl_ms
local key=KEYS[1]; local cost=tonumber(ARGV[1]); local cap=tonumber(ARGV[2])
local rate=tonumber(ARGV[3]); local ttl=tonumber(ARGV[4])
if redis.call('TYPE', key).ok == 'string' then redis.call('DEL', key) end  -- legacy format
local t=redis.call('TIME'); local now=tonumber(t[1])*1000000+tonumber(t[2])  -- µs
local tok=tonumber(redis.call('HGET', key, 't')); local ts=tonumber(redis.call('HGET', key, 'ts'))
if tok==nil or ts==nil then tok=cap; ts=now end
if tok>cap then tok=cap end                                  -- rule shrank (tiers)
local el=(now-ts)/1000000
if el>0 then tok=math.min(cap, tok+el*rate); ts=now end
local ok=0; if tok>=cost then tok=tok-cost; ok=1 end
redis.call('HSET', key, 't', string.format('%.6f',tok), 'ts', string.format('%d',ts),
           'c', cap, 'r', string.format('%.6f',rate))
if ttl>0 then redis.call('PEXPIRE', key, ttl) end
return {ok, string.format('%.6f',tok), string.format('%d',ts)}
```

**Redis Cluster:** each call touches a single key, so it is safe. Document that the tier hash is a single key; for Cluster deployments, shard it into `pc:tiers:{00..ff}`.

### 5.11 New metrics (`portcullis_` namespace)

- `judge_requests_total{judge,outcome}` (outcome: ok, error, timeout, breaker_open)
- `judge_latency_seconds{judge}`
- `judge_suspects_per_call`
- `inspection_findings_total{rule,action}` (action: refused, recorded)
- `model_requests_total{result}` (result: clean, suspicious, dropped, error)
- `model_inference_seconds`
- `verdicts_total{label,confidence_band}` (bands: <0.6, 0.6–0.8, 0.8–0.9, ≥0.9)
- `tier_transitions_total{from,to,source}`
- `active_tiers{tier}`
- `tier_denials_total{tier}`
- `guardrail_trips_total{guardrail}`
- `breaker_state{judge}` (0 closed, 1 half-open, 2 open)
- `signals_dropped_total`
- `tracked_identities`
- `detection_cycle_seconds`
- `suspects_selected_total`

No label may contain an identity, path, or user agent.

### 5.12 The local model (`internal/model`, `internal/scoring`)

**Files.** The encoder (ONNX), its `tokenizer.json`, and the ONNX Runtime library. They are not part of the repository, the binary or the image. `portcullis model pull` downloads them; `judgment.model.auto_pull` does it at startup. The revision, sizes and SHA-256 digests are constants in `bundle.go`, checked at download and at every load. A file that does not match is never parsed or opened as a library. `source` names a mirror and does not relax the digests.

**Runtime.** ONNX Runtime is loaded at run time without cgo, through `github.com/shota3506/onnxruntime-purego`. Supported: Linux amd64 and arm64 with glibc, and macOS. The build tag `nomodel` and every other platform get a stub that reports the model as unsupported, so `CGO_ENABLED=0` cross-compilation keeps working everywhere. The tokenizer is implemented in Go and tested against ids and scores from the reference implementation (`testdata/reference.json`).

**New dependencies.** `onnxruntime-purego` (MIT, no release yet, pinned by commit): the alternative with cgo would end static cross-compilation. `golang.org/x/text` for Unicode normalization, which the tokenizer requires; it was an indirect dependency already.

**Input.** `method=<M> path=<P> query=<Q> body=<B>`, at most 2 KiB and 256 tokens. JSON Web Tokens are masked. Headers, cookies and addresses are left out.

**Scoring.** `Submit` must not block and runs after the response:
- a queue of 4,096 requests, at most 32 per identity; the rest is dropped and counted
- a cache of 65,536 scores by request shape, where digit runs and hexadecimal ids are the same
- not scored: refused and rate-limited requests, exempt paths, plain `/.well-known/` documents
- `workers` goroutines, one ONNX Runtime thread each

**Risk.** Per identity, for 15 minutes, in memory of the replica:
- a request is suspicious from `threshold` on
- it is corroborated if it was answered with 400, 403, 404, 405 or 5xx, or if inspection found a probe, exploit or tool; a 401 or a mere suspicion of inspection does not count
- each different shape weighs 1 if corroborated, else 0.25, and the uncorroborated ones together at most 1
- risk = 1 − exp(−weight / 2.2), so three different corroborated requests give 0.74
- from 0.6 on, the identity is a suspect
- risk is 0 while corroborated suspicious requests are under 2% of the identity's recent ~1,000 requests, to protect shared addresses
- bounded: 16 shapes per identity, 50,000 identities

### 5.13 Inspection (`internal/inspect`, `internal/guard`)

Every admitted request is matched against rules for payload shapes. It happens after the token bucket, so a flood cannot buy inspection time.

| Threat | Examples | Refused in enforce mode |
|---|---|---|
| `exploit` | SQL, command, template and script injection, traversal, SSRF to metadata services, XXE, unsigned tokens, secret files such as `/.env` and `/.git/config` | yes, `403 {"error":"request refused"}` |
| `tool` | a client that announces an attack framework | yes, `403` |
| `probe` | `/actuator`, `/wp-login.php`, backups | no; counts only if the request failed |
| `suspicious` | SQL keywords, a lone quote, script tags in prose | no |

Rules:
- An `exploit` rule must have no innocent reading. When in doubt, it is `suspicious`.
- Inside prose or text longer than a form field, an exploit match drops to `suspicious`, unless the rule says otherwise.
- Expressions are RE2 and run in linear time. Test the worst case, not only the typical one.
- At most `max_body_bytes` of a textual body is read, and the application still gets the body in full.
- Allowlisted identities (G1) and identities pinned to `normal` by an operator (G6) are recorded, never refused.
- In service mode (`/v1/check`) requests are only described, so they are recorded, never refused.

---

## 6. Phased plan (each phase ends green and committed)

| Phase | Scope | Exit criteria |
|---|---|---|
| P0 | Baseline | `go test ./...` result recorded in PR description, even if it fails because the toolchain mismatch forces the toolchain bump into P2. |
| P1 | Rename (§2) | Builds under the new module path. No behavior change. |
| P2 | Toolchain, deps, CI, Docker (§3) | `govulncheck` clean. CI green including docker build. |
| P3 | Bug fixes B1–B24 plus conformance suite (§4) | Every B-row checked, with its test. CHANGELOG "Breaking" section written (B3, B4, B7, B8, B20, env prefix, metric names). |
| P4 | `netx`, `signals`, `policy` (tier store and hot-path application) | Benchmarks within budget. Judgment mode `off` behaves identically to P3. |
| P5 | `detect`, `judge/rules`, `controller`, guardrails, audit, admin APIs | Unit tests for every guardrail. Shadow mode produces decision records. |
| P6 | `judge/typesafe`, `cmd/mockjev` | Contract tests against mockjev pass. The live test passes when `TYPESAFE_API_KEY` is set and is skipped otherwise. |
| P7 | Gateway mode, `cmd/trafficgen`, `cmd/demo-upstream`, demo stack, e2e | `make e2e` and `make demo` work per §8. |
| P8 | Docs: README, `docs/ARCHITECTURE.md` (diagram from §1.2), `docs/OPERATIONS.md` (tuning, shadow→enforce rollout, runbook), `docs/BENCHMARKS.md` | README quickstart runs copy-paste on a fresh clone. |

P6 and the parts of P7 that depended on it (`cmd/mockjev`, the outage demo) were removed in version 2.0:

| Phase | Scope | Exit criteria |
|---|---|---|
| P9 | Remove the remote judges, the budget and `mockjev` | Old settings fail or warn with a message that says what to do. |
| P10 | Inspection and guard (§5.13), new hard evidence (§5.4) | Benchmarks within budget. No harmless sample refused. |
| P11 | Model files, tokenizer, ONNX session, `portcullis model` (§5.12) | Ids and scores match the reference. Tampered files are rejected. All former build targets still compile. |
| P12 | Scoring, risk, `onnx` judge, early cycles | The model alone never leads to `block`. |
| P13 | `artex` scenario, e2e with and without the model, images, manifests, CI | The demo blocks the exploiting agent and holds back the probing one. |
| P14 | Docs for version 2.0 | README quickstart runs copy-paste on a fresh clone. |

---

## 7. Test plan

**Conventions:**
- testify `require`/`assert`.
- Table-driven tests.
- An injectable `clock.Clock` everywhere time matters: no `time.Sleep` in unit tests, except Redis integration where server time is authoritative.
- `-race` always.
- New packages need ≥ 80% statement coverage. `internal/controller` and guardrails need ≥ 90%.

### 7.1 Unit tests (new, beyond the §4 regressions)

| Package | Tests |
|---|---|
| `netx` | `TestClientIP` (≥ 15 cases: no XFF; untrusted peer with XFF → peer; trusted chain of 3; all hops trusted → leftmost; spaces; multiple XFF headers; invalid hop; IPv6 with zone; `::ffff:1.2.3.4`), `TestPrefixOf`, `FuzzClientIP` (never panics; result is peer or appears in XFF) |
| `signals` | `TestRecord_NonBlockingWhenFull`, `TestWindow_RollsSubBuckets`, `TestWelfordCV`, `TestReservoirPathsBounded`, `TestEvictionBeyondMaxIdentities`, `TestUAFamily` table, `TestPathTruncation`, `FuzzSanitizePath` |
| `detect` | `TestBuckets_*` (each feature's thresholds), `TestScore_Monotonic` (more denials never lowers score), `TestHardEvidence_ScannerPaths`, `TestHardEvidence_PrefixCampaign`, `TestSelect_TopNAndMinRequests`, `TestSelect_SkipsAllowlistAndManual` |
| `policy` | `TestTierLookup_Expires`, `TestEffectiveRule_Multipliers` (min capacity 1, min rate), `TestBlockTier_ShortCircuitsStorage` (mock storage asserts not called), `TestRedisTierStore_PubSubPropagation` (integration, 2 stores, < 500 ms) |
| `judge/rules` | Label table for every rule. `TestRules_Deterministic`: same input → same output. |
| `judge/onnx` | The more certain of risk and rules wins; an error once the model keeps failing. |
| `inspect` | One table of payloads per rule, one of harmless look-alikes, prose, encodings, bodies, `BenchmarkInspect_Hostile` |
| `guard` | Refuses only what is blockable and only when told; a probe needs a failure; refused and exempt requests are not scored |
| `model` | Tokenizer against reference ids, digests, tampering, archives, mirrors, `FuzzEncode`; with the model installed: scores against the reference, the 120-request sample |
| `scoring` | Queue and per-identity bounds, cache by shape, corroboration, the 2% rule, expiry, never blocks |
| `controller` | `TestGuardrail_G1`…`TestGuardrail_G10` (one per guardrail), early cycles, `TestCycle_BreakerOpensAfterN`, `TestCycle_FallbackUsedWhenOpen`, `TestCycle_FailStaticOnError`, `TestShadowMode_NoWrites`, `TestAudit_RecordComplete` |
| `server` | Admin auth (HTTP + gRPC), `/v1/report`, `attributes` accepted, `/v1/admin/decisions` filters, tier CRUD |
| `gateway` | `TestProxy_PassesThroughAndRecordsStatus`, `TestProxy_BlockTierNeverHitsUpstream`, `TestProxy_StripsHopByHopHeaders`, `TestProxy_AdminPortNotProxied` |

### 7.2 Integration tests (`-short` skips them)

- Redis storage conformance suite (§4).
- Redis tier store pub/sub propagation.
- Two gateway replicas sharing Redis: a tier set via replica A is enforced by replica B within 1 s.

### 7.3 End-to-end tests (`test/e2e`, build tag `e2e`)

The e2e tests run in-process: an `httptest` server for demo-upstream, the gateway with memory storage and inspection, `detection.interval=500ms`, `mode=enforce`, and `trafficgen` as a library, all with a fixed seed.

| Scenario (trafficgen) | Traffic shape | Must reach within 5 cycles | Must never |
|---|---|---|---|
| `users` | 50 IPs, 0.3–2 rps, jittered, browse + successful login | `normal` | be above `watch` |
| `burst` | 1 IP, 40 rps for 5 s then normal | `normal` or `watch` | `strict` / `block` |
| `scraper` | 3 IPs, 5 rps, sequential `/products/{n}`, fixed interval | `watch` (≥) — see note | `block` |
| `stuffing` | 10 IPs in one /24, POST `/login`, 95% 401 | `strict` (≥) | — |
| `scanner` | 1 IP, sensitive-path list, 404s | `block` | — |
| `flood` | 1 IP, 300 rps on `/` | `block` | — |
| `retrystorm` | 1 API key, 20 rps on `/flaky` (503) | `throttle` | `block` |

> **Note on `scraper`.** §5.6 fixes the rules judge's scrapers clause at 0.75 and
> §5.1 puts `scraper`'s `throttle` floor at 0.8. Implemented literally, an offline
> deployment therefore reaches `watch`, not `throttle`. `TestScenarios/scraper_reaches_throttle`
> asserts the tier that is actually reachable without a model (`watch`) and keeps
> the `block` ceiling. Raising the reachable tier means either lowering the policy
> floor to 0.75 or having a model report ≥ 0.8; both are one-line configuration
> decisions, and neither was taken silently.
| `outage` | a judge that fails for 10 cycles, mid-run | breaker `open`; tiers unchanged except TTL expiry; data-path error rate 0 | panic, any 5xx from gateway |
| `artex` | 10.7.0.1 sends exploit payloads; 10.7.0.2 only asks for pages that sound like administration | 10.7.0.1 `block`; 10.7.0.2 `strict` (needs the model) | a refused payload reaching the upstream; 10.7.0.2 `block` |

The suite also asserts:
- the upstream never receives a request from a `block`-tier identity
- the `users` p99 gateway latency stays < 5 ms throughout, including during the judge outage
- `signals_dropped_total` is 0 at default load

### 7.4 Tests with the real model

`make test-model` downloads the model and runs the tests that need it, in `internal/model` and the `artex` scenario. They are skipped when `PORTCULLIS_JUDGMENT_MODEL_DIR` is not set, so `make ci` needs no download. CI runs them in a job of their own.

---

## 8. Demo (`make demo`)

**Repository additions:**
- `deploy/demo/docker-compose.yaml` runs:
  - `redis`
  - `upstream` (`cmd/demo-upstream`: `/`, `/products/:id` (404 above 1000), `POST /login` (401 unless demo creds), `/api/orders/:id`, `/flaky` (503), `/healthz`)
  - `model`, which downloads the model once into a volume for both gateways
  - **two** `portcullis gateway` replicas behind `nginx:stable-alpine` round-robin on `:8000`, with `trusted_proxies` set to the compose network so XFF from nginx is honored
  - `trafficgen`
- Optional profile `observability`: Prometheus + Grafana with a provisioned dashboard at `deploy/demo/grafana/portcullis.json`. The dashboard shows tier counts, verdicts by label, judge latency, breaker state, and allowed/denied rates.

**Makefile targets:**
- `make demo`: brings up the stack, runs `trafficgen --scenario mixed --duration 120s`, prints the live tier table every 2 s (`portcullis admin tiers --watch`, a thin client subcommand), and ends with a verdict summary.
- `make demo-observability`: adds Prometheus and Grafana.
- `make demo-down`: tears the stack down.

**Expected demo output** (shape):

```
IDENTITY          TIER      LABEL                  CONF  EVIDENCE                 TTL
172.20.0.50       block     vulnerability_scanner  0.93  scanner_paths            59m
172.20.0.61       block     l7_flood               0.91  rate_over_hard_ceiling   58m
172.20.1.0/24 *   strict    credential_stuffing    0.88  auth_fail_ratio_high     29m
172.20.0.70       throttle  scraper                0.82  -                        14m
key:demo-int-7    throttle  misbehaving_client     0.79  -                        14m
```

**Also:** `scripts/demo-walkthrough.md` is a 5-minute narrated script for a screen recording. It covers:
1. baseline users
2. the attacks starting
3. the shadow-mode decisions
4. flipping to enforce via `PUT /v1/admin/config/mode` — this is a production admin endpoint, behind the
   same bearer auth as the rest of `/v1/admin/*`, not something gated to demo builds; the demo simply
   exercises the same shadow-to-enforce rollout an operator would use (see §9)
5. the attack agent: refused payloads, the block, and the client only the model notices
6. the Grafana dashboard

---

## 9. Security and operations notes (put in `docs/OPERATIONS.md`)

- **Roll out in `shadow` mode first.** Compare decision records with ground truth for at least a week. Look at `inspection_findings_total` as well, and exempt endpoints that accept code by design.
- **Storage errors fail closed by default** (`on_storage_error: deny`). Document the trade-off; public-facing gateways may prefer `allow` with alerting.
- **Data sent externally:** none. The only outbound connection is the model download, which a mirror can replace.
- **Cost.** 150–250 MB of memory per process and at most `workers` CPU cores.
- **Honest limits.** Document what the classifier gets wrong and what neither it nor the rules catch (`docs/BENCHMARKS.md`).
- **Runbook entries:** breaker open, model not installed, a legitimate request refused, a client flagged wrongly, blast-radius guardrail tripped, tier store desync (resync interval), and how to clear all tiers (`DELETE /v1/admin/tiers?all=true` with a confirmation header).

---

## 10. Definition of done

**Version 2.0**

- [x] Remote judges, budget and `mockjev` removed; old settings are reported with what to use instead.
- [x] Inspection refuses payloads inline in enforce mode; none of the 70 harmless samples is refused.
- [x] Model files pinned by digest; ids and scores match the reference; tampered files rejected.
- [x] The model scores after the response, never blocks a request, and never leads to `block` on its own.
- [x] Demo stack verified: the exploiting agent blocked, the probing one held at `strict` by the model's risk alone, ordinary users `normal`.
- [x] Images start and score on linux/arm64, and on linux/amd64 under emulation.
- [x] Performance budgets in §5.9 met and recorded in `docs/BENCHMARKS.md`.
- [ ] CI and release workflows run on GitHub with the new `model` job and `-static` builds. Only checked locally so far.

**Version 1.0** (kept as history)

- [x] Renamed to Portcullis, with backward-compatible env reading for one release.
- [x] Go directive, toolchain, and dependencies per §3; `govulncheck` clean
      (`No vulnerabilities found`). All CI jobs run green locally: `go build`, `go vet`,
      `golangci-lint` (0 issues), unit + integration + e2e tests, `bench-smoke`,
      `docker build`, `kubectl kustomize`. The workflows themselves have not been
      executed on GitHub from this environment.
      `google.golang.org/grpc` is pinned to `v1.85.0-dev.0.20260825072537-93e31b48545e`
      because the specified v1.84.0 has GO-2026-6443 (server panic via missing Host
      header) and no released fix exists yet.
- [x] B1–B24 fixed, each with a regression test; conformance suite passes on both backends.
- [x] Signals, detection, tiers, judges (rules, typesafe, mock), controller, guardrails G1–G10, audit, and admin APIs implemented to spec.
- [x] Gateway mode works; the demo stack runs with `make demo` on a fresh clone with no API key (verified: two replicas behind nginx, Redis tiers, scanner blocked, stuffers strict, retry storm throttled).
- [x] All e2e scenarios in §7.3 pass three times in a row (flake check: 81.2 s, 81.1 s, 80.8 s).
- [x] Performance budgets in §5.9 met and recorded in `docs/BENCHMARKS.md`.
- [x] README, ARCHITECTURE, OPERATIONS, BENCHMARKS, and CHANGELOG (with Breaking section) written.
- [x] §4 status column and this checklist updated to reflect reality.
