# Architecture

Portcullis is a token-bucket rate limiter that also refuses exploit payloads and
uses a local model to recognize attackers. This document explains why it is
shaped this way and how the pieces fit together.

## Positioning

**Semantic triage for L7 abuse — deterministic enforcement, model-assisted
policy tiers.**

Portcullis does **not** claim to stop volumetric L3/L4 DDoS. That belongs at
upstream scrubbing. It is aimed at the traffic that survives a scrubbing center:
scrapers, credential stuffing, vulnerability scanners, API enumeration, L7
floods and retry storms — the requests that look like real HTTP. That now
includes AI attack agents, which send few requests, think between them, and
change their user agent and payloads at will. What they cannot hide is what they
ask for, so that is what gets inspected and scored.

## Why the model is not in the request path

The model is a small ONNX text encoder that gives one request a score: the
higher, the more it looks like an attack. It runs inside the process, but three
measured facts keep it off the request path
([BENCHMARKS.md](BENCHMARKS.md#the-local-model)):

| Constraint | The model | Per-request requirement |
|---|---|---|
| Time | about 6 ms per request on one core | the rest of the request path takes about 1 µs |
| Throughput | about 150 requests per second per core | thousands per second during an attack |
| Accuracy on one request | at the default threshold it flags 64% of attacks and 13% of awkward but honest requests | a refusal has to be right |

So payloads that are recognizable for certain are refused by deterministic rules
while the client waits, and the model scores requests after they have been
answered. Its scores only matter once several of them point at the same client.

## The three planes

```
            ┌──────────────────── DATA PLANE (µs, per request) ────────────────────┐
request ──► │ client-IP resolve → tier lookup (in-mem) → token bucket (tier-scaled) │
            │  → inspection (exploit payload → 403 in enforce mode)                 │ ──► upstream / decision
            │            ├──► signals.Record(observation)  [non-blocking, lossy]    │
            │            └──► scorer.Submit(request)       [non-blocking, lossy]    │
            └───────────────────────────────────────────────────────────────────────┘
                    │ windows per identity                 │ requests, once answered
                    │                          ┌─ MODEL (own goroutines, ≤ workers) ┐
                    │                          │ shape cache → score → risk per     │
                    │                          │ identity                           │
                    │                          └────────────────────────────────────┘
                    ▼                                      ▼ risk
            ┌──────────── DETECTION PLANE (deterministic, every cycle) ─────────────┐
            │ aggregate → baseline → anomaly score → hard-evidence flags → top-N    │
            │ suspects → numbers converted to semantic buckets (code, not model)    │
            └───────────────────────────────────────────────────────────────────────┘
                                        │ ≤ 25 suspects / cycle
            ┌──────────── JUDGMENT PLANE (async, bounded, fail-static) ─────────────┐
            │ Judge (onnx | rules | mock) → verdict + confidence                    │
            │ → policy matrix → GUARDRAILS → tier store (TTL) → audit record        │
            └───────────────────────────────────────────────────────────────────────┘
```

### Data plane (`internal/ratelimiter`, `internal/middleware`, `internal/guard`, `internal/gateway`)

One request touches: client-IP resolution, an in-memory tier lookup, a token
bucket, inspection, and two non-blocking channel sends. There is no judge and no
model on this path, no per-request allocation for the tier lookup, and no
blocking on the signals pipeline or the scorer.

- **Client IP** (`internal/netx`): `X-Forwarded-For` is only believed from
  configured `trusted_proxies`. An untrusted peer's headers are ignored
  entirely, so a client cannot mint a fresh bucket per request by rotating XFF.
- **Tiers** (`internal/policy`): an identity's enforcement level is read from an
  in-process mirror. `block` refuses the request before storage is touched;
  other tiers scale the bucket's capacity and refill rate.
- **Buckets**: memory uses striped mutexes and a pure `Refill` function; Redis
  runs one Lua script that reads the *server* clock, so replicas with skewed
  clocks still agree.
- **Inspection** (`internal/inspect`): decodes the path, query, form or JSON body
  and headers, then matches them against rules for known payload shapes and
  attack tools. It runs after the token bucket, so a flood cannot buy inspection
  time. Go's regular expressions run in linear time, and only the first 8 KiB of
  a textual body is read, so a hostile request costs a bounded amount of work.
  - `exploit` findings have no innocent reading, such as `union select` in a
    query parameter or a request for `/.env`. They are refused with `403` in
    enforce mode.
  - `tool` findings name an attack framework. They are refused too.
  - `probe` and `suspicious` findings are never refused. They only count as
    signals, and a probe only when the request failed.
  - The same match inside prose or long text is only `suspicious`: people write
    about SQL injection without attempting it.
- **Observations** (`internal/signals`): recorded after the handler runs, when
  the status code is known. `Record` is a non-blocking send; a full buffer drops
  and counts.

### Model (`internal/model`, `internal/scoring`)

- **Loading.** `portcullis model pull` downloads the encoder, its tokenizer and
  ONNX Runtime. Their sizes and SHA-256 digests are compiled into the binary and
  checked at download and again at every start, so a changed file never loads.
  ONNX Runtime is opened at run time as a shared library; the binary itself is
  built without cgo.
- **Input.** `method=… path=… query=… body=…`, at most 2 KiB, with JSON Web
  Tokens masked. Headers, cookies and client addresses are not part of it.
- **Scoring.** Requests are queued once they have been answered. The queue holds
  4,096 requests and at most 32 of one client, so no client can keep the model
  from looking at the others; what does not fit is dropped and counted. Requests
  that differ only in numbers or hexadecimal ids share a cached score.
- **Risk.** A client's risk grows with the number of *different* suspicious
  requests in the last 15 minutes. One that also failed (400, 403, 404, 405 or
  5xx), or that inspection took for a probe or payload, counts fully; one with nothing else against
  it counts a quarter, and all of those together count as one at most. Three
  different ones, two of them corroborated, make a suspect. If corroborated ones
  are under 2% of a client's recent requests the risk is zero, because an office
  behind one address collects a few of them every day.
- **Limits of the design.** Risk lives in memory, per replica. Two replicas each
  see about half of a client's requests, so it takes the client longer to become
  a suspect; the resulting tier is shared as usual.

### Detection plane (`internal/detect`)

Deterministic and auditable: the same windows always produce the same suspects.

1. **Baseline** — per-identity rps median and MAD over a bounded ring, blended
   with an EWMA.
2. **Score** — a weighted, capped sum of nine features: robust rps z-score,
   denied ratio, auth-fail ratio (gated on enough attempts), 404 ratio, route
   diversity, inter-arrival regularity, 5xx-driven repeats, exploit payloads, and
   the model's risk.
3. **Hard evidence** — the only thing that can unlock `block`:

   | Flag | Raised by |
   |---|---|
   | `exploit_payload` | 3 or more requests carrying an exploit payload |
   | `attack_tool` | a client that announces an attack framework |
   | `scanner_paths` | requests for `/.env`, `/.git/`, `/wp-login.php`, … |
   | `path_brute_force` | 30 or more misses over at least 25 paths, 70% of all requests |
   | `id_enumeration` | 20 or more ids of one endpoint, with 30% of the requests rejected |
   | `auth_fail_ratio_high` | 10 or more login attempts, 80% of them failing |
   | `rate_over_hard_ceiling` | 50 requests per second, sustained over the window |
   | `prefix_campaign` | 5 or more suspects in the same /24 or /48 |

   The model's risk is deliberately not on this list.
4. **Selection** — top `max_suspects` by score, skipping allowlisted identities
   and identities whose tier is manual. An identity needs `min_requests` in the
   window to be considered, unless it sent exploit payloads, announced an attack
   tool, or its risk makes it a suspect.
5. **Semantic bucketing** — code converts numbers into words ("extreme",
   "nearly_all", "machine_like_regular"), which the rules judge reads and the
   audit trail shows.

A cycle runs every `detection.interval`. In enforce mode it also runs early,
at most once a second, when a payload was refused or a client became a suspect.
Early cycles share the interval's allowance of new blocks (G5).

### Judgment plane (`internal/judge`, `internal/controller`)

Asynchronous, bounded and fail-static:

- **Judges** share one closed label set. `onnx`, the default, asks the rules
  judge and the model's risk and reports whichever is more certain; a risk is
  reported as `vulnerability_scanner`. `rules` is a fixed table over the evidence
  flags and buckets, needs no model, and doubles as the fallback. `mock` is for
  tests.
- **Circuit breaker** trips after consecutive failures, which for `onnx` means
  that the model itself keeps failing, and stays open for
  `open_for`. Half-open admits exactly one probe. While open, the fallback judge
  takes over; if there is no fallback, tiers simply stop changing.
- **Guardrails** (G1–G10) are pure functions, each unit-tested. They decide what
  a verdict is actually allowed to do. The model never gets the final say.
- **Audit** — every judged suspect produces a `DecisionRecord` in a ring buffer,
  exposed at `GET /v1/admin/decisions`, including the model's risk as
  `model_risk`. The full identity stays in memory and in the admin API; logs
  carry a SHA-256 prefix.

## Enforcement tiers

| Tier | Multiplier | Meaning |
|---|---|---|
| `normal` | 1.0 | no entry; the configured rule applies |
| `watch` | 1.0 | observed, nothing enforced, a metric label changes |
| `throttle` | 0.25 | a quarter of the capacity and rate |
| `strict` | 0.05 | a twentieth; the request still has a path through |
| `block` | 0.0 | refused immediately, storage never touched |

Escalation is deliberately slow: guardrail G2 allows one tier per cycle unless
deterministic hard evidence is present, so a single confident-but-wrong verdict
cannot slam the gate shut. De-escalation never comes from a verdict (G9) — only
from TTL expiry or an operator.

What that means for an attack agent in enforce mode:

| It sends | What happens |
|---|---|
| exploit payloads | each one gets `403`; the third is hard evidence, and the client is blocked about a second later |
| only probing requests that no rule knows | the model's risk builds up; the client climbs one tier per cycle and stops at `strict` |

## Deployment shapes

- **`portcullis serve`** — the check API. HTTP (`/v1/check`, `/v1/report`) and
  gRPC. Callers own the request; Portcullis answers "allow or deny". It only sees
  what the caller describes in `attributes`, so it records payloads but never
  refuses them.
- **`portcullis gateway`** — a reverse proxy in front of an application. The same
  pipeline, with the upstream status recorded as the observation's outcome.
  Health and admin endpoints live on a separate listener so they are never
  proxied.

Both modes share the tier store, the signals aggregator, the detector, the
controller and the admin API.

## What is deliberately absent

- No model call while a client waits, no per-request Redis round trip for tiers.
- No remote judge. Nothing about a request or a client is sent to a third party.
- No block on the model's word alone.
- No identity, path or user agent in a metric label.
- No shared mutable state between the data plane and the judgment plane other
  than the tier store and the observation buffer.
- No de-escalation driven by a verdict.
