# Operations

## Rolling out the judgment plane

**Start in `shadow` mode and stay there for a while.** In shadow, every cycle
computes suspects, calls the judge, applies the guardrails and writes an audit
record — but never calls `tiers.Set`. Exploit payloads are recorded and let
through. You get the full decision trail with no enforcement.

```bash
# Watch what it would do.
portcullis admin decisions --limit 100

# Compare against your own ground truth: which identities were actually abusive?
curl -s -H "Authorization: Bearer $TOK" 'http://localhost:8081/v1/admin/decisions?label=l7_flood&limit=50'
```

Check what inspection would have refused as well. `action="recorded"` counts the
matches that were let through:

```bash
curl -s http://localhost:8081/metrics | grep portcullis_inspection_findings_total
```

If one of your endpoints accepts code, queries or markup by design (a webhook, a
CMS editor, a GraphQL console), add its path prefix to
`inspection.exempt_paths`. Exempt requests are neither inspected for payloads
nor scored by the model.

Compare for **at least a week** before enforcing. Then set `judgment.mode:
enforce` in the configuration (`PORTCULLIS_JUDGMENT_MODE=enforce`) and roll it
out.

To switch a running replica without a restart:

```bash
portcullis admin mode enforce
```

**This changes only the replica that answers, and only until it restarts.** With
several replicas behind one address, the others stay in shadow and keep letting
exploit payloads through. Send the command to each replica, or change the
configuration.

Roll back the same way, with `shadow`. Refusals stop with the next request. Existing tiers expire on their own TTL; they are not modified by a
mode change.

## Storage error policy

`storage.on_storage_error` defaults to **`deny`**: if the backend fails on the
request path, the request is denied and answered `503`, not `429`.

- Fail-closed is the right default for a security tool: an unusable limiter must
  not become an open door.
- Public-facing gateways may prefer `allow` with alerting, if dropping traffic
  during a Redis hiccup is worse for you than letting it through. If you choose
  `allow`, alert on `portcullis_ratelimit_storage_failures_total` without delay.
- A full in-memory bucket table (`memory.max_keys`) is treated as a capacity
  denial, never as permission to proceed, and shows up as
  `portcullis_ratelimit_storage_failures_total{reason="capacity"}`.

## The local model

`judgment.judge: onnx`, the default, needs three files next to the binary: the
request classifier, its tokenizer, and ONNX Runtime. None of them is part of the
binary or the container image.

### Installing it

```bash
portcullis model pull      # downloads what is missing, about 90 MB
portcullis model check     # loads it and scores a few requests
```

Every file is checked against a SHA-256 digest that is compiled into the binary,
at download and again at every start. `pull` replaces a damaged file and leaves
good ones alone, so it is safe to run on every deployment.

The files go to `judgment.model.dir`, by default `portcullis/model` in the user's
cache directory. `judgment.model.auto_pull: true` makes `serve` and `gateway`
download missing files themselves. The container image sets that, with the
directory `/var/lib/portcullis/model`: mount a volume there, or every new
container downloads the files again. The Kubernetes manifests use an init
container instead.

| Platform | What to do |
|---|---|
| Linux amd64 and arm64 with glibc, macOS on Apple silicon | `model pull` |
| macOS on Intel | install ONNX Runtime 1.23 or later, name its library in `judgment.model.library`, then `model pull` |
| musl (Alpine), FreeBSD, Windows, 32-bit | `judgment.judge: rules` |

The normal Linux binaries need glibc for the model. On a system without it, use
the release files ending in `-static`; they have no model support.

**Without internet access**, copy the directory from a machine that has it, or
serve the files from a mirror and set `judgment.model.source` (or `-source`) to
its URL. The mirror needs the same file names in one directory; the digests
still apply, so it does not have to be trusted:

- `encoder.onnx`, or `encoder_int8.onnx` for `precision: int8`
- `tokenizer.json`
- `onnxruntime-linux-x64-1.32.0.tgz`, `onnxruntime-linux-aarch64-1.32.0.tgz` or
  `onnxruntime-osx-arm64-1.32.0.tgz`

### What it costs

| | |
|---|---|
| Memory | 150–250 MB per process, against about 30 MB with `judge: rules` |
| CPU | about 6 ms on one core per request that is scored (4 ms with `int8`) |
| Start | about 0.1 s to load |

`judgment.model.workers` is the number of requests scored at once and so the
number of cores the model may use. One worker scores about 150 different
requests per second. That goes further than it sounds, because requests that
differ only in numbers or ids share a score. When the queue is full, requests go
unscored: `portcullis_model_requests_total{result="dropped"}` rises, and nothing
else happens. Add workers if it keeps rising outside of attacks.

### What the model sees

The method, path, query string and the start of a textual body of each request
that was answered, at most 2 KiB, with JSON Web Tokens masked. It does not see
headers, cookies or client addresses. Refused and rate-limited requests are not
scored, nor are exempt paths and `/.well-known/` documents.

With `serve`, it sees what the caller puts in `attributes`. The response status
is not known at that point, so a suspicious request only counts fully when
inspection recognizes it too.

Nothing leaves the process. The only outbound connection Portcullis makes for
the model is the download.

### When a client is flagged wrongly

1. Look at the decision. `model_risk` is the model's part in it, and `evidence`
   lists the deterministic flags:

   ```bash
   curl -s -H "Authorization: Bearer $TOK" \
     'http://localhost:8081/v1/admin/decisions?identity=203.0.113.7' | jq '.decisions[0]'
   ```

2. Let the client back in, and keep it there while you look:

   ```bash
   portcullis admin set-tier --ttl 4h 203.0.113.7 normal
   ```

3. Score the requests it sent. A score at or above the threshold is suspicious,
   and `rule` names the inspection rule that matched, if any, with `(refused)`
   if that alone gets the request a `403`:

   ```bash
   portcullis model check "GET /internal/admin/settings" "GET /search?q=shoes"
   # score   3.2  rule -    6.5ms  GET /internal/admin/settings
   # score  -3.3  rule -    6.8ms  GET /search?q=shoes
   ```

4. Pick the narrowest fix: `inspection.exempt_paths` for an endpoint, the
   guardrail `allowlist` for a client (an office, a monitoring system), or a
   higher `judgment.model.threshold` for everyone. At 3.0 the model flags 4%
   instead of 13% of our awkward but honest samples, and 50% instead of 64% of
   the attacks.

The model likes to flag administration pages, so an internal tool behind
Portcullis is the usual case. A flagged request alone does nothing: the client
must send three different ones within 15 minutes, two of which failed, and they
must be at least 2% of its requests. Even then the tier stops at `strict`.

## Runbook

### Breaker open

`portcullis_breaker_state{judge="onnx"} == 2`, and
`portcullis_judge_requests_total{outcome="error"}` is climbing. The model fails to run:
`portcullis_model_requests_total{result="error"}` rises too, and the log has the
reason.

1. The gateway keeps serving, refusing payloads and enforcing limits. With
   `judgment.fallback_judge: rules`, the default, clients are still judged on
   the deterministic evidence. Only the model's opinion is missing.
2. Run `portcullis model check` on the same machine. If it fails there too, run
   `portcullis model pull` and restart. Memory limits are the other thing to
   check.
3. The breaker tries again after `judgment.circuit_breaker.open_for`; a single
   success closes it.

### Startup fails: "model is not installed"

`judgment.judge` is `onnx` and the files are missing. Run `portcullis model pull`
as the same user, or with the same `-dir`. Startup fails on purpose: falling
back quietly would leave you with less protection than you configured.

### A legitimate request gets 403

The body is `{"error":"request refused"}`, and the log line `exploit payload`
names the `rule`. Reproduce it with `portcullis model check`, which prints the
rule for a request line, then exempt the path. An application's own `403` has
no such log line.

### Blast-radius guardrail tripped

`portcullis_guardrail_trips_total{guardrail="G5_blast_radius"}` rises, meaning
either more than `max_new_blocks_per_cycle` identities tried to enter `block`, or
the share of *other* identities that are already non-normal exceeded
`max_non_normal_fraction`.

This is the guardrail working: something is trying to block a large slice of
your traffic. Investigate before raising the limits — a mis-tuned
`detection.min_score` or a scan of your own infrastructure is the usual cause.

### Tier store desync

With Redis tiers, each replica keeps a local mirror fed by pub/sub and repaired
by a full resync every 10 s. If a replica shows tiers that others do not:

1. `portcullis admin tiers` against each replica and compare.
2. Wait 10 s: the resync should converge them.
3. If it does not, check the replica can reach Redis and subscribe to
   `pc:tiers:events`; a blocked pub/sub connection still leaves the resync as a
   safety net.

Expired entries do not accumulate. The memory store prunes on a one-minute
ticker; the Redis store reaps expired fields from `pc:tiers` during the reads
it already does, deleting a field only while it still holds the value that
read saw, so an identity re-escalated by another replica mid-sweep keeps its
fresh entry. Neither store reports expired entries from `List`, so
`portcullis admin tiers` shows only what is actually in force.

### Clearing all tiers

```bash
curl -X DELETE -H "Authorization: Bearer $TOK" -H 'X-Portcullis-Confirm: all' \
  'http://localhost:8081/v1/admin/tiers?all=true'
```

The confirmation header is required: this is a blunt instrument that will let
every blocked identity back in immediately.

### Multiple replicas and the model's risk

The model's risk and the traffic windows are per replica, in memory; only the
resulting tiers are shared through Redis. Behind a load balancer that spreads
requests evenly, each replica sees a fraction of what a client does, so a slow
attacker takes longer to stand out. Inline refusals are not affected. Balancing
by client address keeps detection at full strength.

### Multiple replicas and the audit ring

The audit ring is **per replica**, in memory. With two replicas, a tier may have
been set by the replica you are not querying, so
`GET /v1/admin/decisions` on one replica can be missing the record that produced
a tier another replica holds (the tier table itself is shared). Either query both
replicas, or ship `judgment.audit.log: true` lines to your log pipeline and treat
that as the system of record.

## Metrics worth alerting on

| Signal | Why |
|---|---|
| `portcullis_breaker_state == 2` for > 5m | the model keeps failing; judgment runs on the fallback |
| `rate(portcullis_model_requests_total{result="dropped"}[5m])` staying high | the model cannot keep up; add `judgment.model.workers` |
| `portcullis_inspection_findings_total{action="refused"}` | exploit payloads being refused: an attack, or a rule that does not suit an endpoint |
| `rate(portcullis_ratelimit_storage_failures_total[5m]) > 0` | storage failing; with `deny` this is traffic loss |
| `portcullis_signals_dropped_total` rising | the observation buffer is saturating; detection is losing data |
| `portcullis_guardrail_trips_total{guardrail="G5_blast_radius"}` | an escalation storm was stopped |
| `histogram_quantile(0.99, rate(portcullis_http_request_duration_seconds_bucket[5m]))` | the data plane's latency budget |
| `portcullis_tracked_identities` near `signals.max_identities` | eviction is about to start dropping the least active identities |

| `portcullis_tier_denials_total{tier="block"}` | traffic being refused outright, before storage is touched |

## Configuration notes that bite

- **`signals.window`** sets the aggregation window *and* the denominator of every
  rate. A 60 s window means a 5 s burst of 40 rps reads as ~3 rps. Size it to the
  behavior you want to detect.
- **`detection.interval`** is the loop period. Suspects must accumulate
  `detection.min_requests` inside the window before they are considered at all.
- **`trusted_proxies` empty** means no `X-Forwarded-For` is believed and every
  request is attributed to the peer address — correct behind no proxy, wrong
  behind one.
- **`admin.tokens_env`** must be non-empty in the environment, or every admin
  request is rejected (fail-closed).
- **`memory.max_keys`** is a safety valve against key churn, not a tuning knob;
  if you reach it, find out why keys are unbounded.
- **`inspection.max_body_bytes`** is how much of a body is looked at, 8 KiB by
  default. A payload behind that much padding is not seen. The same goes for
  compressed and binary bodies.
- **Prose is not refused.** A payload surrounded by ordinary sentences counts as
  text about an attack: it is recorded as suspicious, not refused.

### Configuration that refuses to start

These fail at startup rather than degrading quietly, because each one would
otherwise change what the deployment enforces while it still reported healthy.

- **A judge that was removed in 2.0**: `typesafe`, `systemone` or `openai`, as
  `judge` or `fallback_judge`. Use `onnx` or `rules`.
- **`judge: onnx` without the model**, on a platform that cannot run it, or with
  `inspection.enabled: false`. The model reads what inspection captures.
- **`fallback_judge: onnx`.** The fallback is there for when the model fails.
- **`judgment.policy` lists out of order.** Each label's rules must descend by
  `min_confidence`, because the first rule a verdict clears is the one that
  applies. An ascending list would silently match the loosest rule forever.
- **A malformed CIDR in `judgment.guardrails.allowlist`.** Entries containing
  `/` must parse as a prefix. Non-address entries (API keys, service names)
  are still accepted as exact-match identities.
