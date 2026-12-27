# Read API

All routes are served on loopback only and require the single administrator
session. There is no CORS, no public route and no write route other than
`POST /api/v1/reports`, which is authenticated per node and is the only path
the ingress proxy forwards.

## Freshness model

One rule set, one implementation (`storage.Evaluate`), used by the list, the
overview and the detail route. A client that implements its own ageing will
disagree with the server.

The state is derived from **exactly one record**: the newest stored observation
by `observed_at` for that node. The record's own `received_at` is used, so an
older observation arriving late cannot replace the state of a newer one.

```
no record                                  -> never
now - received_at  > 45s                   -> stale   (the agent stopped sending)
received_at - observed_at > 60s            -> late    (a backlog delivered it late)
now - observed_at  > 45s                   -> stale   (its own observation aged out)
observed_at > now + 45s                    -> stale   (clock skew; clock_skew = true)
otherwise                                  -> fresh
```

`late_backfill` is also returned as an independent boolean, because a node can
deliver one record late and the next one fresh.

A future-dated sample cannot stay fresh: the last rule makes severe forward
skew visible instead of hiding it behind a negative age.

Thresholds are returned with every list response so a client can age values
locally between events, including with SSE disconnected:

```json
{"now": "2026-12-26T04:00:00Z", "stale_after_secs": 45, "late_after_secs": 60,
 "skew_tolerance_secs": 45}
```

## GET /api/v1/nodes

One row per registered node, including nodes that have never reported.

```json
{"now":"…","stale_after_secs":45,"late_after_secs":60,"skew_tolerance_secs":45,
 "nodes":[{"node_id":"node-alpha","state":"fresh","stale":false,
   "late_backfill":false,"clock_skew":false,
   "last_received":"2026-12-26T03:59:58Z","last_observed":"2026-12-26T03:59:58Z",
   "observed_age_secs":2,"received_age_secs":2,"samples":17280}]}
```

`last_received` and `last_observed` are kept as compatibility aliases: they are
the timestamps of the same record the state came from.

## GET /api/v1/overview

The whole fleet in one request: status, a few current values and the newest
daily inspection per node. The console must not fan out into one request per
node to paint a list.

```json
{"now":"…","stale_after_secs":45,"late_after_secs":60,
 "nodes":[{"node_id":"node-alpha","state":"fresh","…":"…",
   "latest":{"cpu_pct":25.0,"mem_used_bytes":1048576,"mem_total_bytes":4194304,
             "mem_used_pct":25.0,"disk_worst_pct":42.0,"load1":0.42,"uptime_s":900},
   "inspection":{"id":12,"total":4,"pass":2,"fail":1,"unknown":1,
                 "observed_at":"2026-12-26T02:00:00Z","coverage_pct":28.6}}]}
```

`latest` is `null` for a node that has never reported; individual values are
`null` when that metric was not sent or was unavailable. `null` means "not
measured", never zero.

## GET /api/v1/latest?node=

Newest stored metrics for one node, plus the same state block. `state`,
`stale`, `late_backfill`, `clock_skew`, `observed_age_secs` and
`received_age_secs` match the list exactly.

## GET /api/v1/metrics?node=

Series available in the newest sample, for populating a metric picker. A silent
node still lists what it last sent.

## GET /api/v1/series?node=&metric=&from=&to=

One series, at a resolution chosen by retention: raw inside 48h, minute buckets
inside 30 days, hourly buckets beyond. `missing: true` marks a sample whose
source was unavailable, so a chart draws a gap.

## GET /api/v1/inspections?node=&limit=

Imported daily inspection summaries, newest first. The response carries a
`note` stating the record is a sanitized digest, not a full inspection.

## GET /api/v1/inspections/{id}

One inspection with its checks. `value` is absent when the check carries no
measurement (for example an `unknown` status).

## Errors

| Status | Meaning |
| --- | --- |
| `400` | Missing or malformed parameter |
| `401` | No session, or the session expired |
| `404` | Unknown inspection id |
| `409` | Report replay (ingest only) |
| `503` | Storage unavailable |
