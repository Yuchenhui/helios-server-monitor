# Threat model

Scope: the report path (node to receiver), the operator path (browser to
server), and the stored time series. Out of scope: host hardening of monitored
machines, and anything the dashboard cannot do by design.

## Assets

- Node keys, which allow writing samples for one node.
- The administrator password and session, which allow reading the fleet.
- Stored telemetry, which reveals load, outages and service names.

## Key compromise

A stolen node key lets an attacker submit plausible fake samples for that node.

- Mitigation: keys are per node with no shared secret, delivered out of band,
  never logged or returned by the API, and revocable by deleting the record.
  Sample IDs are unique, so injected data is bounded to what the attacker
  writes, and gaps remain visible for the same node under honest operation.
- Residual risk: a compromised node is indistinguishable from a healthy node,
  and forged history is only detectable by discontinuity, not authenticity.
  Rotating keys regularly narrows the window.

## Replay and duplicate delivery

Replayed requests would inflate history or fake freshness.

- Mitigation: signature covers node ID, timestamp, nonce, method, path and raw
  body; timestamps must be within ±300s; nonces are single-use per node and
  retained for the window; the cache rejects instead of evicting; concurrent
  duplicates are resolved by storing the nonce in the same transaction as the
  sample.
- Residual risk: a request replayed within the window before the first copy is
  processed is caught by the nonce, but two nodes behind one clock cannot help
  each other; a broken node clock causes its own rejections, which is visible
  as staleness rather than as silent corruption.

## Cross-node and cross-tenant confusion

One node submitting as another, or a body claiming a different node.

- Mitigation: the signed string contains the envelope node, the body's node ID
  must match it, and keys are per node. Unknown nodes get the same `401` as bad
  signatures.
- Residual risk: none beyond key compromise; there is no shared signing secret.

## Interception and impersonation

- Mitigation: HTTPS only, certificate verification against system roots or a
  pinned CA, no redirects, bounded response reads, no interpretation of
  response bodies.
- Residual risk: a compromised CA or pinned CA file enables impersonation of
  the receiver; the agent cannot detect that its samples were dropped.

## Exposed ingestion endpoint

The receiver is the only internet-facing route.

- Mitigation: only `POST /api/v1/reports` is proxied; the dashboard, SSE and
  read API stay on loopback behind an operator tunnel; body size, rate and time
  limits are enforced at the proxy and in the handler; responses carry no
  inventory data.
- Residual risk: unauthenticated flood traffic still consumes bandwidth and
  parse time up to the size limit. Signature checks are cheap, but the proxy
  must rate-limit sources.

## Storage exfiltration

The SQLite file contains fleet topology and history.

- Mitigation: single file on a dedicated directory with restrictive
  permissions, loopback-only server, no export endpoint, no credentials in the
  database (node keys are the exception and are treated as secrets), logs
  exclude raw bodies and keys.
- Residual risk: filesystem-level access to the host yields full history.
  Encryption at rest is a host responsibility, not a server feature.

## Agent as an attack surface

The agent runs on monitored hosts.

- Mitigation: non-root, read-only counter access, no shell, no exec, no
  listener, no remote configuration, no self-update, no container socket,
  bounded queue. Service probes are fixed loopback URLs from the local config
  and expose only state and latency.
- Residual risk: a compromised local config lets an attacker point probes at
  loopback services and learn reachability; responses are never stored.

## Denial of service against the server

- Mitigation: body bound, per-node nonce bound (reject when full), login rate
  limiting, single admin session, SSE with per-connection backpressure drop,
  retention pruning on an interval.
- Residual risk: many invalid requests still cost a parse attempt each; only
  the proxy can absorb a volumetric flood.

## Accepted design decisions

- HMAC requires the verifier to hold node keys. Keys are stored server-side and
  never echoed; asymmetric signing was not adopted because it adds key
  distribution work without solving storage compromise.
- The dashboard is read-only. No remediation, shell or restart capability
  exists, so a dashboard compromise cannot become fleet control.
