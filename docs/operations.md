# Operations guide

How to run Plecto Proxy behind a fleet: the shutdown/readiness contract a front load balancer can
rely on, and the knobs that tune it. Companion to the [hardening guide](hardening.md) (which
covers multi-instance state semantics); this page covers process lifecycle.

## Graceful shutdown: the contract

On `SIGTERM` / `SIGINT`, a `plecto` process runs this sequence, in this order
([ADR 000039](ADR/000039.md), [ADR 000059](ADR/000059.md)):

1. **`/readyz` flips to `503 draining`** — immediately, before anything else changes. New
   connections are still accepted and served normally.
2. **The readiness grace elapses** (`[listen.drain] readiness_grace_ms`, default `0`). This is
   the time your load balancer needs to observe the 503 and take the replica out of rotation.
   With the default `0`, this step collapses and the drain starts at once.
3. **The drain starts.** The listeners stop accepting. Every open connection is told to finish
   its in-flight work and close: HTTP/1.1 keep-alive stops, HTTP/2 and HTTP/3 send GOAWAY
   (h3 clients can safely retry rejected requests elsewhere — they are refused with
   `H3_REQUEST_REJECTED`). Upgrade tunnels (WebSocket) are closed — a long-lived tunnel does
   not get to hold the drain open.
4. **The drain window bounds step 3** (`[listen.drain] window_ms`, default `30000`). One
   window, shared by every path — TCP requests, h3 requests, tunnels. Whatever is still open
   when it expires is cut (fail-closed).
5. The process exits `0`.

`/healthz` (liveness) stays `200` through all of it: a draining process is exiting on purpose,
and a liveness probe that restarted it would defeat the drain. Point your LB's rotation checks
at `/readyz`, and any restart-supervisor checks at `/healthz`.

```toml
[listen.drain]
readiness_grace_ms = 5000   # ≥ your LB's health-check interval × unhealthy threshold
window_ms = 30000           # how long in-flight work may finish
```

Both endpoints live on the admin listener (`[observability] admin_addr`), which is off by
default — zero-downtime rollouts behind an LB require it to be set. Note that `[listen.drain]`
and `[observability]` are captured at startup: changing them is a restart, not a reload
(see [Reload vs restart](#reload-vs-restart)).

## Probing from inside the container: `plecto healthz`

The official image is distroless — no shell, no curl — so a Docker/Compose `healthcheck:` cannot
shell out to anything. `plecto healthz` is the self-probe: it reads `[observability] admin_addr`
from the manifest (no second copy of the address in the Compose file), performs one bounded
HTTP/1.1 GET, and exits `0` on a 2xx response, `1` on anything else — never `2`, which the
Docker healthcheck contract reserves. It probes `/readyz` by default, because a Compose
`depends_on: condition: service_healthy` is a start-ordering gate — readiness semantics; pass
`--live` to probe `/healthz` for a restart supervisor, or `--admin-addr <host:port>` to skip the
manifest lookup.

```yaml
# distroless: exec-array form only — a string test: would need the /bin/sh the image lacks
healthcheck:
  test: ["CMD", "/usr/local/bin/plecto", "healthz", "/etc/plecto/manifest.toml"]
  interval: 30s
  timeout: 5s
  retries: 3
```

In Kubernetes, prefer `httpGet` probes straight at the admin endpoints (the kubelet probes from
outside the container; nothing needs to run in the image) — the table below already points them
at `/readyz` / `/healthz`.

## Choosing `readiness_grace_ms`

The rule: **the grace must cover the time between the first failed readiness check and the LB
actually removing the replica.** If the LB is still routing to the replica when the drain
starts, those clients see refused connections — the exact blip the contract exists to prevent.

| Front | What to set |
| --- | --- |
| No LB (direct clients, single instance) | `0` (the default). Nothing watches `/readyz`; a grace only delays shutdown. |
| Kubernetes | ≥ readiness probe `periodSeconds × failureThreshold` of the Pod. Point the readinessProbe at `/readyz`, the livenessProbe at `/healthz`. |
| Active health checks (interval × consecutive failures) | ≥ that product (plus any post-fail hold-down your front LB applies). |
| Passive health checks (interval × unhealthy threshold) | ≥ that product. |
| DNS-based routing | ≥ record TTL. If the TTL is minutes, prefer removing the record first and only then signalling. |

**Removal from rotation is not ordered before `SIGTERM`.** In Kubernetes the two are concurrent:
at the same time as the kubelet starts the Pod's graceful shutdown, the control plane evaluates
removing that Pod from the EndpointSlice objects backing its Services, and that update reaches each
dataplane eventually rather than atomically. A replica can therefore still be handed new
connections after it has taken `SIGTERM`. That is precisely why the probe-derived bound above stays
the safe choice: `readiness_grace_ms` has to cover the removal propagating, not assume it already
happened.

`window_ms` is a separate concern: it bounds how long **accepted** work may finish. Size it to
your slowest legitimate request — the default 30 s matches the default per-try upstream timeout.

Then check the supervisor's side of it. **Its kill grace must exceed
`readiness_grace_ms + window_ms`** — and under defaults it does not, by any margin: Kubernetes'
`terminationGracePeriodSeconds` defaults to 30 s, exactly the default `0 + 30000`, so the `SIGKILL`
lands as the window expires rather than after it. Docker is tighter still. `docker stop` sends
`SIGTERM` and then `SIGKILL` after a grace period the daemon defaults to 10 seconds for Linux
containers (per container: `--stop-timeout`), and Compose's `stop_grace_period` defaults to the
same 10 seconds — so a 30 s window cannot finish there at all: the process is killed mid-drain and
its connections are severed rather than closed on the drain's own terms. Either bring
`readiness_grace_ms + window_ms` under the container's stop grace, or raise the stop grace above it.
Recreation stops the old container, so the same grace applies to `docker compose up` as to
`docker compose stop`.

With `window_ms = 8000` and the default `readiness_grace_ms = 0`, on the same service as the
healthcheck above:

```yaml
stop_grace_period: 12s   # > readiness_grace_ms + window_ms
```

## Watching a drain (and tunnels)

The admin `/metrics` endpoint exposes, alongside the RED signals:

- `plecto_requests_in_flight` — requests currently being served; a drain waits for these.
- `plecto_tunnels_active` — upgrade tunnels currently open ([ADR 000048](ADR/000048.md), [ADR 000122](ADR/000122.md)).
  Each holds a global and per-source-IP connection slot, a circuit-breaker permit, and a load-balancer pick for its whole life, so this
  gauge is the first thing to check when a breaker opens or least-request skews without
  matching request volume. It is also what a drain will cut: tunnels do not outlive shutdown.
- `plecto_tunnel_bytes_down_total` / `plecto_tunnel_bytes_up_total` — bytes relayed
  downstream (upstream → client) and upstream (client → upstream) by tunnels, recorded as
  each tunnel closes.
- `plecto_filter_inline_fallbacks_total{reason="pool_exhausted|pool_filling|breaker_open"}` — header-hook calls of inline-eligible filters that fell back to the blocking pool ([ADR 000119](ADR/000119.md)). `pool_exhausted` = every pooled instance was busy (the pool cap is below the worker count under load); `pool_filling` = instances not built yet or being recycled; `breaker_open` = the filter's trap breaker is open.
- `plecto_filter_inline_duration_seconds` (histogram) — wall time of each inline filter hook call on the async worker. Its upper buckets show how long a trusted filter can hold a worker.

## Per-route request metrics

Two RED metric families carry a `route` label ([ADR 000112](ADR/000112.md), [ADR 000116](ADR/000116.md)):

- `plecto_requests_total{route="<name>",status_class="<1xx..5xx>"}` — counts completed requests by resolved
  route name and HTTP status class (previously labeled only with `status_class`).
- `plecto_rate_limited_total{route="<name>"}` — counts requests rejected by the native token-bucket rate limiter,
  labeled by route (previously unlabelled).

`plecto_request_duration_seconds` is **unchanged** and carries no `route` label. Classic histograms require
`routes × (buckets + 2)` series (about an order of magnitude more than counters); per-route duration histograms
are deferred until concrete demand warrants the cardinality cost.

Requests that no route answered — a no-route **404**, an ingress-rejected authority or path **400**, or an overload
**503** before a route is selected — count under the fixed sentinel `route="unmatched"`. This keeps the sum of
`plecto_requests_total` equal to the total request count. `plecto_rate_limited_total` is **never emitted** for
`unmatched` (rate limits attach only to declared routes). The sentinel value is always the literal string
`"unmatched"`; raw request paths or host headers are never placed into metric labels.

Every declared route's series exist at `0` upon scrape (registered at scrape time from the active manifest, avoiding
missing-series PromQL issues). When a route is removed during a `SIGHUP` reload, its existing metric series remain in
exposition, **frozen** at their last counter value, until the process restarts. This ensures Prometheus `rate()` and
`increase()` do not mistake route removal for a counter reset or missing data.

### Series budget

`plecto_requests_total` deliberately exceeds Prometheus's usual rule of thumb of keeping metric cardinality below
10 series per family ([ADR 000112](ADR/000112.md), Decision 6). The series count is strictly bounded by the
manifest — it is declared by the operator and cannot grow from request traffic.

The series budget is:

`(declared routes since process start + 1) × 5` for `plecto_requests_total`, plus one `plecto_rate_limited_total`
series per route name registered since process start.

For example, a configuration with 20 routes produces:

`(20 + 1) × 5 = 105` `plecto_requests_total` series + `20` `plecto_rate_limited_total` series = **125 series**.

Routes added across reloads expand this budget, while removed routes retain their frozen series until process restart.

## The access log: field contract

The access log is opt-in and **off by default**. Turn it on with `[observability] access_log`
(captured at startup, like the rest of `[observability]` — turning it on is a restart):

```toml
[observability]
access_log = true
```

Plecto then emits one `tracing` event per request on the `plecto::access` target, and the binary's
JSON subscriber renders it as one line. The event's fields sit at the **top level** of that line,
beside `timestamp` / `level` / `target` — an ingestion layer can map them straight into typed
slots without unwrapping a nested object first.

```json
{"timestamp":"...","level":"INFO","client":"203.0.113.7","scheme":"https","method":"GET","authority":"api.example.com","path":"/v1/items","route":"/v1/items","status":200,"duration_ms":12,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","message":"access","target":"plecto::access"}
```

> **Migrating from a release before this line was flattened:** the same fields used to sit inside
> a `fields` object (`fields.method`, `fields.status`, …). The names are unchanged; only the
> nesting is gone. Point your ingestion mapping at the line root.

| Field | Type | Meaning |
| --- | --- | --- |
| `client` | string | The address the transaction is attributed to: the connection peer, or — behind a declared `[listen.trusted_proxy]` ([ADR 000103](ADR/000103.md)) — the client that proxy named. The same address the re-issued `X-Forwarded-For` and the per-client rate limit use, so the log agrees with enforcement. |
| `scheme` | string | `http` or `https` — taken from the wire, never from an inbound `X-Forwarded-Proto`. |
| `method` | string | The request method as received. |
| `authority` | string | The request's host authority. |
| `path` | string | The request path **without its query string**. |
| `route` | string | The resolved route name (the explicit `name` if declared, otherwise `<host><path_prefix>` with host lower-cased when `match.host` is set, else `match.path_prefix`), or `unmatched` if no route answered the request (no-route 404, rejected authority/path 400, overload 503) ([ADR 000112](ADR/000112.md), [ADR 000116](ADR/000116.md)). Matches the `route` metric label. |
| `status` | number | The status Plecto returned to the client. A transport error the proxy could not answer is recorded as `502`. |
| `duration_ms` | number | Whole milliseconds from the start of the transaction to the response head. |
| `trace_id` | string | W3C trace id (32 lowercase hex chars) — the caller's, when it sent a `traceparent`, otherwise one Plecto minted. |
| `span_id` | string | W3C span id (16 lowercase hex chars) of Plecto's own request span — the id it propagates upstream. |
| `response_body_inspection_skipped` | string (absent otherwise) | Why a route that declared an `on-response-body` filter served a response that filter never saw ([ADR 000098](ADR/000098.md)): `streaming-content-type`, `content-encoding`, `partial-content`, or `over-cap`. On every other transaction — including every route with no such filter — the key is **absent**, not `null`; don't pin an ingestion mapping on a null value. |

Two properties this line is meant to keep:

- **It carries no secrets.** No `Authorization`, no `Cookie`, no header values at all, and the path
  is logged without its query string. Sending an access log to a lower-trust destination than the
  traffic itself is therefore not, on its own, a disclosure.
- **`trace_id` / `span_id` are always present, sampled or not.** They join the line to whatever
  sampling kept downstream, and for an unsampled transaction the line is the only handle on it.
  Correlating a slow request with its trace is `trace_id` on both sides.

**The field set is a contract, on the same footing as the manifest schema.** Adding, renaming, or
removing a field is a change to a published interface: it is listed under **Changed** in
[`CHANGELOG.md`](../CHANGELOG.md) with a migration note, under the pre-1.0 versioning policy stated
there. Pin your ingestion mapping to the field names above rather than to field order or to the
line's overall shape.

## Trace export: `otlp_endpoint`

`[observability] otlp_endpoint` is the collector's **base URL** — the exporter appends `/v1/traces`
to it, mirroring `OTEL_EXPORTER_OTLP_ENDPOINT` — and, like the rest of `[observability]`, it is read
at startup, so changing it is a restart. Port and path are optional.

**Export is plaintext OTLP/HTTP only.** Plecto implements that subset of the exporter spec, where
the scheme is the sole transport-security determinant, so the value must be an `http://` base URL;
any other scheme fails `plecto validate` **and** startup, fail-closed, rather than starting clean
and exporting nothing ([ADR 000111](ADR/000111.md)). To reach a TLS-only collector, run an
OpenTelemetry Collector beside the proxy (the agent pattern), point `otlp_endpoint` at it over plain
`http://`, and let the collector originate TLS — which is also where the export credentials belong.

```toml
[observability]
otlp_endpoint = "http://127.0.0.1:4318"  # the local collector originates TLS onward
```

## Naming a route: the `name` key

Every `[[route]]` entry can declare an optional `name` string to identify it in logs and metrics
([ADR 000112](ADR/000112.md), [ADR 000116](ADR/000116.md)):

```toml
# Virtual hosts with different match.host need no explicit name:
[[route]]
upstream = "public-svc"
[route.match]
host = "public.example"
path_prefix = "/"

[[route]]
upstream = "protected-svc"
[route.match]
host = "protected.example"
path_prefix = "/"

# Routes sharing host and path_prefix (e.g. split by method) still need explicit names:
[[route]]
upstream = "app"
[route.match]
path_prefix = "/api/items"
method = "GET"

[[route]]
name = "items-write"
upstream = "app"
[route.match]
path_prefix = "/api/items"
method = "POST"
```

- **Default value**: if `name` is omitted, the resolved name defaults to `<host><path_prefix>`
  (with `match.host` lower-cased) when `match.host` is set, else `match.path_prefix`
  ([ADR 000116](ADR/000116.md)). In the virtual host example above, the two unnamed routes on `"/"`
  with different hosts resolve to `public.example/` and `protected.example/` respectively. In the
  method-split example, the unnamed `GET` route resolves to `"/api/items"`. The host is lower-cased
  because routing compares host case-insensitively ([ADR 000034](ADR/000034.md)), and the value is always
  the declared `match.host`, never the request's authority header ([ADR 000112](ADR/000112.md),
  [ADR 000116](ADR/000116.md)).
- **Uniqueness is enforced fail-closed**: resolved route names must be unique across the entire manifest.
  Virtual hosts differentiated by `match.host` resolve to distinct names by default and do not collide.
  However, when two routes share both host and `path_prefix` (such as routes split by HTTP method,
  headers, or query parameters), leaving both unnamed causes a collision. Manifests with colliding
  resolved names fail `plecto validate`, startup, and `SIGHUP` reload fail-closed; the operator must
  assign an explicit `name` to disambiguate.
- **Empty and whitespace-only names are rejected**: a route name cannot be empty or consist only of whitespace
  (Prometheus treats empty label values as absent labels, which would violate metric family consistency).
- **`unmatched` is reserved**: declaring `name = "unmatched"` is rejected fail-closed, preserving that name
  for requests answered outside any route.

The resolved route name appears in the access log (`route` field) and in metric series (`route` label on
`plecto_requests_total` and `plecto_rate_limited_total`), linking log lines and metric series directly to
the manifest declaration without dashboard drift when routes are reordered.

## Declared response headers: which responses they land on

A route can declare the response headers it always wants, without a filter:

```toml
[[route]]
upstream = "app"
[route.match]
path_prefix = "/"
[route.headers]
set = { "X-Content-Type-Options" = "nosniff", "Referrer-Policy" = "no-referrer" }
remove = ["server"]
```

Both keys are optional, but the block must declare at least one of them. **Values are literals** —
no conditionals, no interpolation from the request, no patterns. A header whose value depends on
the request is a per-request decision, which is a filter's job
([ADR 000029](ADR/000029.md) · [ADR 000100](ADR/000100.md)).

**The declaration is a floor, not a suggestion.** It is applied after the response filter chain and
before compression, so:

- `set` **replaces** any same-named header the upstream or a filter produced (every copy of it, if
  there were several), and `remove` drops the name entirely. `remove` runs first, so a name in both
  lists ends up set.
- Header names are matched case-insensitively — `X-Frame-Options` and `x-frame-options` are the same
  declaration, and declaring both in one `set` is rejected as ambiguous.
- It lands on **every response the route answers**, including the ones you cannot see coming: a
  filter's `replace`, a filter's short-circuit, a chain's fail-closed 5xx, the native rate limit's
  429, and the forward-side 502 / 503 / 504. A security header whose whole value is that it does
  not disappear when things break therefore does not disappear when things break.

**One gap, deliberate.** A response returned **before** a route is chosen carries no declaration,
because there is no route to take it from. That is the no-route **404** and the path-normalization
**400** (an ambiguous or root-escaping request target, rejected at ingress). If you need a header on
those too, terminate elsewhere or accept the gap — a listener-wide declaration is not offered.

**Validation is fail-closed.** An invalid header name or value fails `plecto validate`, startup, and
reload rather than being dropped at request time. So does naming a hop-by-hop header
(`connection`, `transfer-encoding`, `upgrade`, `te`, `trailer`, `keep-alive`, `proxy-connection`,
`proxy-authorization`, `proxy-authenticate`) or `content-length`: connection management belongs to
the transport, and the length belongs to the body Plecto actually sends — a declared one would be a
response-desync primitive.

## Request timeouts: which value actually applies

Two bounds govern a forwarded request, and an upstream declares the default for both:

| Knob | What it bounds | Default | `0` means |
| --- | --- | --- | --- |
| `request_timeout_ms` (per-try) | one attempt's time to the response **headers**; the body then streams without a deadline | `30000` | no per-try bound — the long-poll / streaming opt-out |
| `overall_timeout_ms` | the whole transaction: every attempt **plus** the backoff between them | `0` | no overall bound |

A route can override either of them for its own traffic, so routes with genuinely different latency
budgets share one upstream instead of forcing a duplicate `[[upstream]]` (which would duplicate its
health prober and split its circuit-breaker state):

```toml
[[upstream]]
name = "app"
addresses = ["127.0.0.1:9000"]
request_timeout_ms = 5000     # the default every route to this upstream inherits
[upstream.health]
path = "/healthz"

[[route]]                     # inherits 5000
upstream = "app"
[route.match]
path_prefix = "/api"

[[route]]                     # same upstream, a longer budget
upstream = "app"
[route.match]
path_prefix = "/images/resize"
[route.timeouts]
request_timeout_ms = 30000
overall_timeout_ms = 45000

[[route]]                     # same upstream, no per-try bound at all
upstream = "app"
[route.match]
path_prefix = "/events"
[route.timeouts]
request_timeout_ms = 0
```

**The resolution order is one rule: the route's value if it declares one, otherwise the upstream's**
— per knob, independently. A route that sets only `overall_timeout_ms` still runs on the upstream's
per-try value.

**Omitting a field and writing `0` are different things.** Omitted takes the upstream's value; `0`
disables that bound for this route. `[route.timeouts] request_timeout_ms = 0` is therefore how a
streaming route opts out of a short upstream default — it is not the same as leaving the block out.

**Both bounds apply together, and the tighter one wins.** Each attempt is bounded by the per-try
value *and* by whatever is left of the overall budget, whichever is smaller; the overall budget keeps
shrinking as attempts and backoff spend it. An `overall_timeout_ms` smaller than the per-try value is
not rejected — the runtime simply applies the smaller one, so a single attempt may be cut short.

Exceeding either fails closed with **504**, and the fault marker says which one:
`x-plecto-fault: upstream-timeout` for a per-try expiry, `request-timeout` for the overall deadline.

Two things this deliberately does not do. Nothing renders the *resolved* value: to know what a route
runs under, read its `[route.timeouts]` and then its upstream's fields. And `max_retries`,
`[upstream.circuit_breaker]`, and `[upstream.outlier_detection]` stay per-upstream — they describe
the backend (how much load it may take, whether it is broken), not this route's time budget
([ADR 000102](ADR/000102.md)).

## Upgrading: two independent version series

Plecto ships **two version series, and they move independently**:

| Series | What it versions | Where you see it |
| --- | --- | --- |
| Binary / image / library crates | The proxy itself: manifest schema, CLI, data plane, host | `plecto --version`, the image tag, the crate versions |
| `plecto:filter@<version>` | The WIT contract between the proxy and your filters | `plecto --version`'s `filter contracts:` line, and one startup log line per filter |

**Bumping the proxy never requires rebuilding a filter.** The host keeps loading every contract
version it ships support for, so a filter built against an older contract keeps running across
proxy upgrades — including patch upgrades that carry security fixes. Take them.

The two places that answer the two different questions:

```console
$ plecto --version
plecto 0.17.0 (profile: minimal)
filter contracts: plecto:filter@0.1.0, plecto:filter@0.2.0, plecto:filter@0.3.0, plecto:filter@0.4.0
```

That is what **this binary accepts**. What each of **your** filters actually bound is a separate
question, answered at startup (and on every reload) by one line per filter:

```json
{"timestamp":"...","level":"INFO","filter":"hello","contract":"plecto:filter@0.3.0","isolation":"trusted","message":"filter loaded","target":"plecto_control"}
```

Before an upgrade, check that every `contract` you see there is still on the new binary's
`filter contracts:` list. If it is — and it will be, unless the release notes declare a contract
version retired — the upgrade needs no filter work at all. A major contract version stays loadable
for at least two release series and its retirement is declared in its own ADR, per the
compatibility policy in [ADR 000085](ADR/000085.md); it is never dropped silently.

### Filter execution: inline vs blocking pool

Header hooks (`on-request` / `on-response`) of inline-eligible filters run directly on the async
Tokio worker instead of offloading to the blocking pool. A filter is eligible when declared
`isolation = "trusted"` and `dispatch = "auto"` (default), imports only non-blocking host APIs
(`host-log`, `host-clock`, `host-config`), imports state interfaces (`host-kv`, `host-counter`,
`host-ratelimit`) only with the in-memory backend, and attaches no blocking capabilities (no outbound
HTTP/TCP, no WASI). Because redb calls (including counter and rate-limit updates) wait for a
batched commit that periodically syncs to disk, they may block; state-using filters under redb
therefore keep the blocking-pool path. The chain stops at the first ineligible filter (or when no
idle pooled instance is available) and the rest of the chain continues on the blocking pool.

Because an inline filter consumes CPU directly on the proxy worker thread (bounded by the
per-request deadline), CPU-heavy trusted filters should keep per-request work small, declare
`dispatch = "blocking"`, or declare `isolation = "untrusted"`. Body hooks always run on the blocking pool.
Watch `plecto_filter_inline_duration_seconds` to decide when a filter should be switched to
`dispatch = "blocking"`, and `plecto_filter_inline_fallbacks_total{reason="pool_exhausted"}` to see
whether the trusted pool is too small (`pool_size`).

## CI pre-flight: `plecto validate --resolve`

A manifest edit or a filter digest bump should fail in CI, not at reload time. `plecto validate
<manifest.toml>` runs every fail-closed startup check that needs no artifact — strict parse,
route/upstream/TLS checks — and mutates nothing (no state file is created), so it is safe to run
against the production manifest anywhere. `--resolve` extends it to the artifact layer: each
`[[filter]]`'s OCI layout is resolved, the pinned digest is compared, the loader's provenance gate
runs — trusted component/SBOM signatures plus SBOM↔component binding — and each component is
checked against every `plecto:filter` world the binary ships, still with no serving, no wasmtime
`Engine`/`Store`, no compilation, no state ([ADR 000094](ADR/000094.md),
[ADR 000114](ADR/000114.md)).

The provenance gate is the same function the loader calls at startup and on `SIGHUP`, not a
re-implementation, so a green pre-flight and a green load cannot drift apart at the artifact layer.
Exit code is the contract: `0` when everything would load, non-zero otherwise. On success each
filter prints its provenance line and a contract line:

```
filter auth OK: artifact verified (sha256:…)
filter auth contract OK: satisfies plecto:filter@0.4.0 (static check — a pass is not a load guarantee; the real load remains authoritative)
```

```bash
plecto validate manifest.toml            # static: config alone
plecto validate --resolve manifest.toml  # + digest pins, signatures, SBOM binding, contract
```

The contract check reads the component's own type section and only ever **adds a rejection**: a
filter built against a WIT version this binary no longer ships fails here instead of at the first
request. A pass is not a load guarantee — the static check is deliberately more permissive about
WebAssembly proposals than the runtime is, and the real load remains authoritative. A filter that
imports outside the contract (a Go/TinyGo guest's `wasi:*`, an outbound capability) is reported as
`contract UNCHECKED` rather than rejected: what is lent to it is the manifest's decision, not this
gate's.

One thing stays load-time-only, by design: trusted `init()` behaviour needs instantiation, which
would break validate's "mutates nothing" contract — it still fails closed at the actual load. The
authoring-side pipeline that feeds this check (`plecto conformance` → `plecto package` → pin the
printed digest) is in [writing a filter §5](writing-a-filter.md); since 0.8.0 the underlying gate
scores each case with a five-way verdict, and everything except `pass` and `na` — including
`environment`, a run that could not lend a capability the component imports — keeps the exit code
non-zero.

## Reload vs restart

Configuration changes do not need this machinery at all: `SIGHUP` re-reads the manifest and
swaps it atomically, fail-closed, with zero connection impact ([ADR 000039](ADR/000039.md)).
Reach for the shutdown sequence only when the *binary or host* must go away — deploys, node
drains — and let rolling replicas + the readiness contract make that invisible to clients.

**Rotating a file the manifest points at counts as a config change.** The reload gate digests
the referenced files' bytes, not just their paths, so overwriting a `[[tls]]` certificate and
key, an `[upstream.tls]` CA or client identity, the `[resumption]` STEK, or a
`[filter.config_files]` secret **in place** and sending `SIGHUP` rebuilds and swaps — no manifest
edit needed. A certbot deploy hook is therefore just `cp` (or the renewal itself) followed by
`kill -HUP`. Two halves back that: public material (certificates, CA bundles) rides the logged
config version, while secret material (private keys, the STEK, config-file values) rides a
separate fingerprint that is deliberately never logged — a logged digest over a low-entropy
secret would be an offline brute-force oracle. Two things still need a restart rather than a
reload: `[trust]` and `[state]`, both rejected fail-closed by `SIGHUP`. A third group is
**startup-fixed rather than rejected**: the listener half of `[listen]` (`addr`,
`advertised_port`, `proxy_protocol`, `trusted_proxy`, `drain` — everything except
`[listen.client_auth]`, which a reload does consume) and all of `[observability]` are captured
when the process starts. Editing only those sections leaves the config version unchanged, so
`SIGHUP` logs "unchanged" and swaps nothing — plan a restart for them.

## Memory allocator tuning (Linux glibc)

On Linux GNU targets, Plecto caps glibc's dynamic memory arenas at process startup (via `mallopt(M_ARENA_MAX, ...)`) before the Tokio runtime spawns its worker threads. This bounds virtual memory fragmentation and resident set size (RSS) under bursty concurrent allocations.

The shipped default cap is **32** (revised from the earlier default of 4; see [`bench/methodology.md`](../bench/methodology.md#2026-09-27--アリーナ既定値を判断するための分離計測t3), [`performance/HISTORY.md`](../performance/HISTORY.md#2026-09-28-allocator-arena-default-transition-4--32), and [ADR 000118](ADR/000118.md)). In 2-round isolated measurements on the reference host (i7-13700K, glibc 2.39), N=32 limited the throughput gap relative to glibc's own default to 2.3% on auth and 1.9% on rate limiting, while cutting proxy peak RSS by 22.4% and post-load 15s settled RSS by 23.0% compared to glibc's default.

However, moving from cap 4 to 32 increases memory usage: on the reference host, 1 MiB body peak RSS grew from ~167 to ~260 MiB (+55%) and 15s post-load settled RSS increased from ~140 to ~198 MiB (+42%). Deployments requiring the earlier, lower-memory footprint can preserve the initial cap of 4 directly by setting:

```bash
PLECTO_MALLOC_ARENA_MAX=4
```

The arena limit is configured at launch via `PLECTO_MALLOC_ARENA_MAX`:

- **Unset or non-numeric string**: Uses the shipped default (`32`).
- **`4`**: Preserves previous default behavior (ADR 000038 / [ADR 000118](ADR/000118.md)), reducing body RSS retention compared to 32 at the expense of high-concurrency throughput (on the reference host, auth throughput was ~24.2% lower and rate-limit throughput was ~15.1% lower under 4 than under 32; or ~26.0% lower on auth and ~16.7% lower on rate limiting relative to glibc default).
- **`4`–`16` (or `24`)**: Serves as a tuning range and starting point for memory-constrained environments, rather than a universal recommendation. Intermediate caps (e.g. 16 or 24) trade throughput for smaller heap retention without dropping all the way to 4's throughput penalty.
- **`0`**: Skips calling `mallopt`, leaving glibc's external configuration untouched (e.g. host environment variables, tunables, or glibc's built-in default). This delegates arena management entirely to glibc and is not an assertion of "unlimited".
- **Negative integer (e.g. `-1`)**: Kept for backwards compatibility; behaves as a no-op (does not call `mallopt`).

This tuning applies only to Linux GNU environments; on musl, macOS, and other platforms it is a compile-time no-op. Because `mallopt(M_ARENA_MAX)` only limits the creation of *new* arenas and cannot reclaim existing ones, any change requires a process restart rather than a configuration reload (`SIGHUP`).
