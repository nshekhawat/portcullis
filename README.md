# Portcullis

Rate limiting, exploit blocking and a local model that recognizes attackers.

A portcullis is a castle gate that drops instantly. A gatekeeper decides how far
to lower it. Portcullis splits those jobs the same way: deterministic code
refuses exploit payloads and enforces limits on every request, and an
asynchronous, bounded, fail-static judgment plane decides which clients get less.

It is meant for the attackers that a plain rate limit misses, including AI
agents (such as the ARTEX framework) that try one careful request after another
at a human pace.

- **Exploit payloads are refused inline.** SQL injection, command injection, path
  traversal, SSRF and similar payloads get a `403` in microseconds.
- **A local model scores the rest in the background.** A small ONNX request
  classifier runs inside the process. There is no API key, no per-call cost, and
  no request data is sent to anyone.
- **Repeat offenders are slowed down, then blocked.** An address that sends a few
  payloads is blocked within seconds. One that only looks suspicious is held to a
  twentieth of its limit.

Portcullis does not stop volumetric L3/L4 DDoS; that belongs at upstream
scrubbing. It does not replace fixing the application either: see
[what it misses](docs/BENCHMARKS.md#how-good-is-the-classifier).

## Quickstart

Requires Go 1.27. Go fetches the right toolchain if yours is older.

```bash
git clone https://github.com/nshekhawat/portcullis.git
cd portcullis

# Build and run the check API on :8080 (HTTP) and :9090 (gRPC).
make build
./bin/portcullis model pull     # once: about 90 MB, verified against built-in digests
./bin/portcullis serve

# In another shell: ask if a request is allowed.
curl -s -X POST http://127.0.0.1:8080/v1/check \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"203.0.113.7","resource":"login"}'
# {"allowed":true,"limit":100,"remaining":99,"reset_at_unix":...}
```

Run it in front of an application instead:

```bash
./bin/portcullis gateway --upstream http://127.0.0.1:3000 --listen :8000 --admin-listen :8081
```

Or with containers. The image downloads the model on first start, so give it a
volume to keep it in:

```bash
make docker
docker run -p 8080:8080 -p 9090:9090 \
  -v portcullis-model:/var/lib/portcullis/model \
  ghcr.io/nshekhawat/portcullis:latest
```

Nothing is refused by the judgment plane until you turn enforcement on; see
[Operations](#operations).

To run without the model, set `judgment.judge: rules`
(`PORTCULLIS_JUDGMENT_JUDGE=rules`). Inspection, rate limits and the
deterministic detection rules all keep working.

### Where the model runs

| Platform | Model |
|---|---|
| Linux amd64 and arm64 (glibc), macOS on Apple silicon | `model pull` fetches everything |
| macOS on Intel | supply an ONNX Runtime 1.23 or later with `judgment.model.library` |
| Linux with musl (Alpine), other platforms, `-static` release builds | not available; use `judge: rules` |

## The demo

The demo stack runs everything: two gateway replicas behind nginx, a demo
application, Redis for shared state, and a traffic generator that plays out real
abuse shapes, among them an attack agent.

```bash
make demo                 # ~2 minutes; starts in shadow, prints the live tier table
make demo-observability   # adds Prometheus and Grafana
make demo-down
```

While it runs:

```bash
./bin/portcullis admin tiers --watch
./bin/portcullis admin decisions --limit 25
./bin/portcullis admin mode enforce      # start enforcing, on the gateway that answers
./bin/portcullis admin set-tier --ttl 15m 203.0.113.7 throttle
```

See [scripts/demo-walkthrough.md](scripts/demo-walkthrough.md) for a five-minute
narrated tour.

## How it works

```
request ─► client IP ─► tier lookup ─► token bucket ─► inspection ─► application
                             ▲              │ 429          │ 403          │
                             │              └──────┬───────┴──────────────┘
                             │                     ▼ non-blocking
                             │        ┌─ traffic windows per client ─► evidence, score
                             │        └─ request classifier ─────────► risk
                             │                     │
                             │                     ▼ every 10 s, or at once after an attack
                         tier store ◄─ GUARDRAILS ◄─ policy matrix ◄─ judge
```

- **The model is never in the request path.** It needs about 6 ms per request on
  one core, so requests are scored after they have been answered, from a bounded
  queue. Repeated request shapes are scored once.
- **The model never gets the final say.** Ten code-level guardrails decide what a
  verdict may do; `block` needs enforce mode *and* deterministic hard evidence
  *and* confidence above a floor.
- **Escalation is slow.** One tier per cycle unless hard evidence is present, so
  one confident-but-wrong verdict cannot slam the gate shut.
- **The data plane keeps working when the judge does not.** Circuit breaker,
  fallback judge, and no tier changes on a failing cycle.
- **One suspicious request means little.** The classifier is often wrong about a
  single request, so it takes three different suspicious ones, at least two of
  which also failed or tripped a rule, before a client is judged at all.

Full detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Enforcement tiers

| Tier | Effect |
|---|---|
| `normal` | the configured rule applies |
| `watch` | observed and counted; nothing enforced |
| `throttle` | 25% of the capacity and rate |
| `strict` | 5%; still has a path through |
| `block` | refused immediately, storage never touched |

## Configuration

Copy `config.yaml.example` and edit, or set anything in the environment with the
`PORTCULLIS_` prefix (`PORTCULLIS_SERVER_HTTP_PORT=8080`). The pre-rename
`RATE_LIMITER_` prefix still works for one release and logs a deprecation
warning.

The sections that matter most:

```yaml
server:
  trusted_proxies: ["10.0.0.0/8"]   # whose X-Forwarded-For is believed; empty trusts nobody
admin:
  tokens_env: PORTCULLIS_ADMIN_TOKENS
storage:
  backend: memory                    # memory | redis
  on_storage_error: deny             # fail closed
ratelimit:
  default_rule: { name: default, capacity: 100, refill_rate: 100, period: 1m }
  rules:
    login: { capacity: 10, refill_rate: 10, period: 1m }
inspection:
  enabled: true                      # look for exploit payloads; refuse them in enforce mode
  exempt_paths: []                   # e.g. ["/webhooks/"]; prefixes that legitimately accept code
judgment:
  mode: shadow                       # off | shadow | enforce
  judge: onnx                        # onnx (local model and rules) | rules | mock
  model:
    dir: ""                          # empty: portcullis/model in the user's cache directory
    precision: default               # default | int8 (faster, marginally less accurate)
    auto_pull: false                 # download missing files at startup
    workers: 1                       # CPU cores the model may use
  policy:
    l7_flood: [ { min_confidence: 0.8, tier: block }, { min_confidence: 0.6, tier: strict } ]
  guardrails:
    block_min_confidence: 0.9
    block_requires_hard_evidence: true
```

Note that `refill_rate` is **tokens per `period`**: `refill_rate: 10, period: 1m`
is ten per minute, and `capacity` is the burst.

Upgrading from 1.x? The remote judges are gone and `onnx` is the default. The
[changelog](CHANGELOG.md) lists what to change.

## API

### Public

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/check` | allow or deny a request (`identifier`, `resource`, `tokens`, optional `attributes`) |
| `POST` | `/v1/report` | report the upstream status of a request you already made |
| `GET` | `/health`, `/ready` | liveness and readiness |
| `GET` | `/metrics` | Prometheus metrics |

### Admin (bearer token from `PORTCULLIS_ADMIN_TOKENS`)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/admin/tiers` | every active tier |
| `PUT` | `/v1/admin/tiers/:identity` | set a manual tier (`{tier, ttl, reason}`) |
| `DELETE` | `/v1/admin/tiers/:identity` | clear one tier |
| `DELETE` | `/v1/admin/tiers?all=true` | clear all tiers (needs `X-Portcullis-Confirm: all`) |
| `GET` | `/v1/admin/decisions` | audit trail (`limit`, `identity`, `label`) |
| `GET`/`PUT` | `/v1/admin/config/mode` | read or change the judgment mode |
| `GET`/`DELETE` | `/v1/status/:key`, `/v1/reset/:key` | pre-rename aliases, still authenticated |

The gRPC service `portcullis.v1.RateLimiterService` mirrors `/v1/check` and
`/v1/report`; `portcullis.v1.AdminService` mirrors the admin tier and decision
API. gRPC server reflection is **off** by default.

## Metrics

Namespace `portcullis_`. The judgment plane adds `judge_requests_total`,
`judge_latency_seconds`, `verdicts_total{label,confidence_band}`,
`tier_transitions_total`, `active_tiers`, `tier_denials_total`,
`guardrail_trips_total`, `breaker_state`, `signals_dropped_total`,
`tracked_identities`, `detection_cycle_seconds` and `suspects_selected_total`.
Inspection adds `inspection_findings_total{rule,action}`, and the model adds
`model_requests_total{result}` and `model_inference_seconds`.

No label carries an identity, a path or a user agent, and the resource label is
restricted to configured rule names plus `other`.

## Operations

Read [docs/OPERATIONS.md](docs/OPERATIONS.md) before enforcing anything. The
short version:

- Roll out in `shadow` for at least a week and compare decision records with
  ground truth.
- Storage errors fail closed by default.
- `portcullis admin mode` changes one replica until it restarts. To enforce on
  all of them, set `judgment.mode` in the configuration.
- Exploit payloads are refused only in `enforce` mode. Watch
  `inspection_findings_total` in shadow first, and exempt endpoints that accept
  code or queries by design.
- The only outbound connection is the model download. Judging sends nothing.

Measured performance: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Development

```bash
make ci             # build, go vet, golangci-lint, go test -race ./...
make test-short     # unit tests only (skips the Redis integration tests)
make e2e            # the end-to-end suite (build tag e2e)
make test-model     # downloads the model and runs the tests that need it
make bench          # benchmark smoke
make proto          # regenerate from api/proto/portcullis/v1/portcullis.proto
```

The implementation follows [docs/SPEC.md](docs/SPEC.md), which records the
design decisions, the bug list it closed, and what is still outstanding.
