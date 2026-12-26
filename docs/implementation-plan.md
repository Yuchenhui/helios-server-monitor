# Helios Server Monitor — Implementation Plan

Public, MIT-licensed, single repository. Two Go binaries, one SQLite file, one operator.
Phases are ordered by dependency; each is reviewable on its own and unblocks the next.

## Invariants (a violation is a review failure)

- Exactly two binaries: `cmd/agent` (Linux, read-only, non-root) and `cmd/server` (SQLite, loopback-bound). No external database, broker, or container runtime.
- Agent is push-only: one HTTPS `POST /api/v1/reports` every 15s; success is `204 No Content`. The agent MUST NOT execute commands, listen on any socket, self-update, fetch remote configuration, or read a container-runtime socket.
- Server listens on loopback only and refuses to start otherwise; the UI is reached over an operator-provided SSH tunnel.
- One administrator, one active session, browser-only SSE. Agents cannot query the fleet; browsers cannot submit reports.
- Use only synthetic node IDs and explicitly non-secret test keys in fixtures. English-only user-visible strings. Bundle ECharts locally; no runtime CDN fetch.
- Store node ID, stable sample ID, UTC observation and receipt times, schema and collector versions. Use a local monotonic clock only for elapsed intervals. Never compare monotonic clocks across hosts or boots.

## Metric contract

A versioned envelope carries one observation and its measurements. Each metric has a fixed name, unit and optional dimensions. Reject malformed shapes and unknown names for that schema. Mark missing data as unavailable, never zero.

- `cpu.pct` — total and per-mode (user, system, iowait, idle) usage over the sample interval.
- `mem.used` — bytes used plus cache and swap fields, with the `/proc/meminfo` computation fixed in the doc so charts stay comparable across kernel versions.
- `disk.used.pct` — per configured mount; `disk.io` — read and write bytes per second per device.
- `net.rx` / `net.tx` — bytes per second per interface, counter wraparound handled with 64-bit deltas.
- `uptime.s` — seconds since boot. Treat a reboot or counter reset as a gap in rates.
- `service.state` — optional local health observations for explicitly configured services. Use fixed loopback HTTP checks with timeouts, no redirects and no response bodies in reports. Send only a service alias, state, latency and observation time. No remote target selection.

## Phase 1 — Protocol contract (start here, no application code)

- [ ] `docs/protocol.md`: request shape, headers, status codes, canonicalization order, error taxonomy. `docs/`
- [ ] `docs/test-vectors.json`: at least 6 signed-request vectors (valid, tampered body, stale timestamp, duplicate nonce, wrong node ID, oversized body). `docs/`
- [ ] `go.mod` with module path and Go toolchain pin; `Makefile` targets for build, lint, unit test, soak. `./`
- [ ] `docs/threat-model.md`: key compromise, replay, tunnel-only exposure, storage exfiltration; each with a stated mitigation and residual risk. `docs/`

Accept: contract fixes the canonical string, clock window, body limit (64 KiB), and nonce-set capacity; every status code is reachable by a described case. Fail: any ambiguity that two implementers would resolve differently — resolve in the doc, not in code.

## Phase 2 — Protocol and auth core

- [ ] Specify unambiguous framing for the method, path, request timestamp, nonce, node ID and raw body. Use standard HMAC-SHA256 and constant-time verification. `internal/protocol/`
- [ ] Check a ±300s request window. Keep authenticated nonces until the request can no longer be accepted. Reject excess requests rather than evicting live entries. `internal/auth/`
- [ ] Node key registry: 32 random bytes per node, provisioned out of band, never logged, never returned by any API; revocation deletes the record. `internal/auth/`
- [ ] Status mapping fixed: `400` malformed, `401` bad signature, `409` replayed nonce, `413` oversized, `429` rate-limited, `503` storage down. `internal/api/`

Accept: all six vectors pass as unit tests; rotating one body byte yields `401`; the same vector twice yields `204` then `409`. Fail: verifier reads the decoded body instead of raw bytes, or trusts a caller-supplied node ID that is not inside the signed string.

Note: HMAC requires the verifier to hold node keys. Mitigate with restrictive DB file permissions and no key echo; record this as accepted residual risk rather than inventing asymmetric crypto.

## Phase 3 — Collector

- [ ] CPU from `/proc/stat` deltas, memory from `/proc/meminfo`, uptime from `/proc/uptime`. `internal/collector/`
- [ ] Per-interface counters from `/proc/net/dev` deltas; disk usage per configured mount and device counters from `/proc/diskstats`. `internal/collector/`
- [ ] Sample without fork, exec or shell. Add opt-in local service checks; a probe timeout must not stall host sampling. `internal/collector/`
- [ ] Send to a fixed HTTPS endpoint with certificate checks, no redirects, bounded timeouts and jittered capped backoff. Never act on response bodies. `cmd/agent/`
- [ ] Bound the in-memory retry queue by bytes and age. Count evictions; a restart may lose buffered data. Sign retries with a fresh timestamp and nonce while preserving sample ID and observation time. `cmd/agent/`
- [ ] Local config file only: node ID, endpoint, key reference, mounts, service probes and queue limits. `cmd/agent/`

Accept: a 30-minute run yields correct rates; missing sources affect only their own metrics. A stopped local service changes its state while host reports continue. Fail: negative rates on interface removal, a crash, or unbounded queue growth under a dead endpoint.

## Phase 4 — Storage and retention

- [ ] SQLite in WAL mode, embedded migrations, single writer, no ORM. `internal/storage/`
- [ ] Wire the report handler to storage. Commit replay protection and ingestion atomically. Concurrent copies of one signed request must not both succeed. A fresh retry of an already stored node/sample pair returns 204 without duplicating data. `internal/api/`, `internal/storage/`, `cmd/server/`
- [ ] Tables: raw samples (48h), minute rollups (30 days), hourly rollups (1 year); each rollup stores min, avg, max, count. `internal/storage/`
- [ ] Idempotent rollup job: raw to minute, then minute to hour, committed before any prune of the source bucket. `internal/storage/`
- [ ] Retention pruning on a fixed interval; prune failure is a loud, surfaced error, never silent. `internal/storage/`

Accept: backfilling twice produces identical buckets; after simulated 49h of samples the raw table holds only the last 48h while minute buckets are complete. Fail: pruning ahead of a committed rollup, aggregate drift on re-run, or a locked-DB path that loses the report without a retryable status.

## Phase 5 — API, SSE, and UI

- [ ] Bind to loopback only. Bootstrap one admin locally with an established password hash. Rate-limit login, expire sessions, protect cookies and prevent CSRF. `internal/auth/`, `internal/api/`, `cmd/server/`
- [ ] Show reporting freshness and service health separately. After three missed intervals, mark telemetry stale and service state unknown. Delayed backfill cannot restore live status. `web/`
- [ ] Read endpoints for nodes, time ranges, and rollup resolution; every response scoped to the authenticated admin. `internal/api/`
- [ ] SSE stream for browser live view only, with heartbeat and per-connection backpressure drop. `internal/api/`
- [ ] Vue 3 + TypeScript + ECharts, embedded via `go:embed`; node list, current values, and range charts with explicit gaps on missing data. `web/`

Accept: unauthenticated and cross-origin writes are rejected; SSE carries no agent traffic; a 7-day chart renders from hourly rollups and 24h from raw. Fail: chart interpolates across an outage instead of showing a gap; SSE reconnect storm exhausts server memory.

Deferred by decision, not by omission: threshold alerting, roles beyond one admin, and any write path from the UI. Adding them later must not require a protocol change, which is why the report schema is versioned in Phase 1.

## Phase 6 — Packaging and operational hardening

- [ ] Provide a reverse-proxy example that exposes only the report POST route with TLS, rate and size limits. Confirm the dashboard, SSE and read API cannot be reached through this ingress. `deploy/`
- [ ] Agent unit: non-root user, `NoNewPrivileges`, strict filesystem protection, read-only paths limited to the proc sources it consumes. `deploy/`
- [ ] Server unit: loopback bind, dedicated data directory, restart policy, log rotation bounds. `deploy/`
- [ ] Node onboarding and revocation documented end to end without embedding real identities. `deploy/`
- [ ] Failure matrix executed and recorded: server down, DNS failure, bad TLS chain, clock skew beyond window, revoked node, full server disk, agent restart with buffered data. `docs/`

Accept: agent runs and reports under the hardened unit with no added capability; every failure-matrix row has an observed outcome. Fail: any step requires root at steady state, or the agent survives by disabling verification.

## Phase 7 — Resource and soak validation

- [ ] Agent: RSS at or below 15 MiB (steady and p95), mean CPU at or below 0.5% of one core over 30 minutes. `docs/`
- [ ] Server: RSS at or below 150 MiB with 50 nodes posting every 15s. `docs/`
- [ ] 72-hour soak with one induced 10-minute outage; verify the queue drains, gaps are visible and retries do not duplicate data. `docs/`

Accept: numbers reproduced twice on the same host class with the method written down. Fail: budget met only by dropping samples or lengthening the interval.

## MVP boundary

MVP: Phases 1–6 and the agent and server resource budgets in Phase 7. Include host metrics, local HTTP service health, a private dashboard and hardened units. Complete the soak before broad rollout.
Follow-up: PSI, cgroup v2 container counters, systemd service-state tracking and sanitized read-only imports of inspection summaries. Keep credentials, logs and remediation outside the dashboard.

## First executable step

Phase 1 only: write `docs/protocol.md`, `docs/test-vectors.json`, `docs/threat-model.md`, and the module skeleton. Nothing in `cmd/` or `internal/` is written until the vectors are agreed, because the canonical string is the one decision no later phase can repair cheaply.
