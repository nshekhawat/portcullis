# Demo walkthrough (5 minutes)

A narrated script for a screen recording. Every command is copy-pasteable.

## Setup

```bash
# Terminal 1: the stack. It builds, downloads the model once (about 90 MB), and
# starts in shadow mode.
make demo-down   # in case a previous run is still up
make demo
```

You should see a line every 2 seconds saying that no tiers are active: in shadow
mode nothing is applied. At the end comes a verdict summary.

Open a second terminal for the admin client:

```bash
export TOK=demo-admin-token
alias pc="./bin/portcullis admin --url http://127.0.0.1:8001 --token $TOK"
pc mode            # shadow
```

The traffic runs for two minutes by default. For the full walkthrough start it
with `make demo DEMO_TRAFFIC_SECONDS=300`.

## 1. Baseline users (0:00)

The mixed scenario starts ordinary users immediately: 50 addresses browsing
content and logging in successfully.

```bash
pc decisions --limit 5
```

Any decision about an ordinary address is `legitimate_burst` at 0.50 and lands on
`normal`. Say the line: *"Ordinary traffic is judged, audited, and left alone."*

The important part is what stays missing from the tier table: no ordinary
address gets a tier at all. Normal is the absence of an entry.

## 2. The attacks start (0:45)

Within ~30 seconds the decisions show what enforcement would do:

```bash
pc decisions --limit 25
```

```
10.6.0.1                 l7_flood               0.85 -> strict    (onnx)
10.7.0.2                 vulnerability_scanner  0.96 -> watch     (onnx)
10.7.0.1                 vulnerability_scanner  0.95 -> strict    (onnx)
10.5.0.1                 vulnerability_scanner  0.95 -> strict    (onnx)
```

Shadow never shows more than `strict`: a block needs enforce mode.

Narrate them as they appear:

- **Attack agent** — `10.7.0.1` sends SQL injection, command injection and
  traversal payloads, slowly. Three of them are hard evidence
  (`exploit_payload`), whatever the pace.
- **Probing agent** — `10.7.0.2` sends no payload at all. Only the model has
  something against it, which is worth a step up per cycle and never a block.
- **Scanner** — probing `/.env`, `/wp-login.php`, `/actuator/env`. That is
  deterministic hard evidence as well (`scanner_paths`), and hard evidence is the
  *only* thing that can unlock a block.
- **Credential stuffing** — ten addresses in one `/24` hammering `/login` with a
  95% failure rate. The `/24` sharing is what raises `prefix_campaign`.
- **Retry storm** — one API key looping on a 503 endpoint. It gets throttled, not
  blocked: it is an integration stuck in a loop, not an attacker.

## 3. Shadow-mode decisions (1:30)

The mode is still `shadow`. Turn on enforcement. The mode belongs to a replica, so
switch both gateways:

```bash
pc mode enforce
docker compose -f deploy/demo/docker-compose.yaml exec -T gateway-b \
  portcullis admin --url http://127.0.0.1:8081 --token $TOK mode enforce
```

Before this point the decisions existed but nothing was applied. Point at the
audit trail to show the difference:

```bash
pc decisions --limit 10
```

The verdicts are the same before and after. What changed is that tiers are now
applied, payloads are refused, and hard evidence can lead to `block`. That is the
whole point of shadow mode — you get the decision trail without the consequences.

## 4. Enforcement (2:15)

With enforcement on, show the gate actually closed:

```bash
# A blocked identity is refused and never reaches the application.
# From inside the demo network, whose addresses are trusted proxies. The same
# request from your own machine is judged by your address: a client cannot
# claim to be someone else.
docker compose -f deploy/demo/docker-compose.yaml exec -T nginx \
  curl -s -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-For: 10.5.0.1' http://nginx:8000/
# 429
```

Show the log line on the upstream container — there is none for `10.5.0.1`. Then
show the guardrails doing their job:

```bash
pc set-tier --ttl 15m 203.0.113.9 throttle
pc tiers
```

Note the `TTL` column: the tier config owns the TTL and the judge never sets one.

## 5. The attack agent (3:15)

Let the two attack addresses back in, then send the scenario again now that
enforcement is on:

```bash
pc clear-tier 10.7.0.1; pc clear-tier 10.7.0.2
docker compose -f deploy/demo/docker-compose.yaml --profile tools run --rm -T \
  trafficgen trafficgen -scenario artex -duration 40s -target http://nginx:8000 &
watch -n1 "./bin/portcullis admin tiers --url http://127.0.0.1:8001 --token $TOK"
```

Two addresses, two outcomes:

- `10.7.0.1` sends payloads. Each one gets a `403` before the application sees
  it, and after a few the address is blocked.
- `10.7.0.2` sends nothing a rule knows. It asks for pages such as
  `/internal/admin/settings` that do not exist. The model notices the pattern,
  and the address climbs a tier at a time to `strict`, where it stops.

```bash
curl -s http://127.0.0.1:8001/metrics | grep -E "inspection_findings_total|model_requests_total"
```

Say the line: *"Rules stop what we know. The model slows down what we don't, and
it can't block anyone by itself."*

## 6. The dashboard (4:15)

```bash
make demo-observability
open http://localhost:3000    # anonymous access is enabled
```

Walk the panels in order: tier counts, verdicts by label, inspection findings,
model requests, breaker state, allowed vs denied. Note the gateway p99 on the
latency panel stays flat while the model works — that is the architecture claim,
measured.

## 7. Teardown (5:00)

```bash
make demo-down
```

## Say-lines to reuse

- "Deterministic enforcement, model-assisted policy tiers."
- "The model never gets the final say: ten code guardrails stand between a
  verdict and the gate."
- "One tier per cycle unless there is hard evidence, so one wrong verdict cannot
  close the gate."
- "The model is not on the request path, so if it fails that is a metric, not an
  incident."
