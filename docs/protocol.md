# Report protocol v1

One authenticated request carries one observation. The server acknowledges; it
never returns data an agent may act on. All keys, IDs and values in examples
are synthetic.

## Transport

- `HTTPS` only. The agent verifies the server certificate against the system
  roots or a pinned CA file, and does not follow redirects.
- One request per sample: `POST /api/v1/reports`.
- Request body at most 64 KiB (`64 << 10`). The limit applies to raw bytes
  before decoding; larger bodies get `413`.
- Agent timeouts: 5s dial, 10s total. Response bodies are discarded after at
  most 4 KiB and never parsed.
- Success is `204 No Content` with an empty body.

## Envelope

| Header | Value |
| --- | --- |
| `X-Helios-Node` | Node ID, `^[a-z0-9][a-z0-9-]{2,63}$` |
| `X-Helios-Timestamp` | Unix seconds, UTC, digits only, 10–12 chars |
| `X-Helios-Nonce` | 32 lowercase hex chars, fresh per attempt |
| `X-Helios-Signature` | 64 lowercase hex chars, HMAC-SHA256 |

Headers are ASCII, sent once. The node ID appears both in the header and inside
the body; the verifier requires them to match.

## Canonical string

The signature covers exactly these bytes, with `\n` as a single LF:

```
helios-report-v1\nPOST\n/api/v1/reports\n<timestamp>\n<nonce>\n<node id>\n<raw body>
```

- `helios-report-v1` is the prefix and changes only on a protocol break.
- Method and path are constants: `POST`, `/api/v1/reports`.
- The body is the exact byte sequence received, never a re-encoding of it.
- Signature = lowercase hex HMAC-SHA256 with the node's 32-byte key.
- Verification uses constant-time comparison and rejects non-hex or
  wrong-length signatures as `401`.

Test vectors live in `docs/test-vectors.json`; each case names its expected
status, and the verifier tests replay them.

## Time and replay

- Request timestamps must be within ±300s of server time.
- A nonce is accepted once per node and retained for the full window, keyed by
  node. Reuse yields `409`.
- The cache holds at most 4096 nonces in total. When full, new requests are
  rejected with `429`; live entries are never evicted to make room.
- Every retry is re-signed with a new timestamp and nonce. The sample ID and
  observation time are unchanged, so a retry of an accepted sample is
  indistinguishable from a duplicate delivery and is answered `204` without
  storing a second copy.

## Status codes

| Status | Meaning | Agent behavior |
| --- | --- | --- |
| `204` | Stored, or already stored for this sample ID | Drop the sample |
| `400` | Missing header, bad timestamp, malformed or invalid body | Log, drop, keep running |
| `401` | Unknown node, bad signature, or body/envelope mismatch | Log, drop, keep running |
| `409` | Nonce reuse | Drop the sample; never retry the same signature |
| `413` | Body over 64 KiB | Log, drop |
| `429` | Nonce cache or rate limit | Retry later with backoff |
| `503` | Storage unavailable | Retry later with backoff |

Codes are the remote contract. Reasons stay in local logs. The verifier checks
size, then headers, then the clock, then signature (before decoding), then body
shape and node match, and only then consumes the nonce, so malformed requests
cannot burn replay budget.

## Body

```json
{
  "schema": 1,
  "node_id": "node-alpha",
  "sample_id": "0123456789abcdef0123456789abcdef",
  "observed_at": "2026-01-15T08:00:00Z",
  "collector_version": "0.1.0",
  "metrics": [
    {"name": "cpu.pct", "unit": "pct", "dims": {"mode": "total"}, "value": 12.5, "available": true}
  ]
}
```

- `schema` must be `1`. Unknown fields are rejected.
- `sample_id` is 32 lowercase hex chars, generated once per sample and kept
  across retries.
- `observed_at` is RFC3339 with a `Z` suffix (UTC). It may differ from the
  request timestamp by any amount; the difference is stored as send delay.
- `collector_version` is 1–32 printable characters.
- `metrics` holds 1–1024 entries. Duplicate name+dims combinations are
  rejected.
- `available: false` means the source could not be read. Such metrics carry no
  value and are stored as missing, never as zero.

## Metrics

| Name | Unit | Dimensions | Notes |
| --- | --- | --- | --- |
| `cpu.pct` | `pct` | `mode`: total, user, system, iowait, idle, steal | Delta over the sample interval |
| `mem.used` | `bytes` | `measure`: used, cache, swap_used | Legacy surface, kept for old agents |
| `mem.bytes` | `bytes` | `measure`: total, available, free, used, cache, buffers, swap_total, swap_used, swap_free | Full memory view |
| `disk.used.pct` | `pct` | `mount`: label | `df` rule: `used = blocks - bfree`, `used / (used + bavail)`, rounded up |
| `disk.bytes` | `bytes` | `mount`, `measure`: total, used, free, avail | Same fields `df` prints |
| `disk.inodes` | `count` | `mount`, `measure`: total, used, free | Omitted when the filesystem reports no inodes |
| `disk.inodes.pct` | `pct` | `mount` | Rounded up like `df -i` |
| `load.avg` | `count` | `window`: 1, 5, 15 | `/proc/loadavg`; not per CPU |
| `psi.avg` | `pct` | `resource`: cpu, memory, io; `scope`: some, full; `window`: 10, 60, 300 | Only scopes the kernel publishes |
| `net.bytes` | `bytes` | `interface`, `direction`: rx, tx | Cumulative counter |
| `net.drops` | `count` | `interface`, `direction`: rx, tx | Cumulative counter |
| `net.tcp` | `count` | `measure`: retrans_segs, out_segs | Cumulative, from `/proc/net/snmp` |
| `net.tcp.retrans.pct` | `pct` | none | Delta ratio; unavailable on counter reset |
| `cgroup.mem` | `bytes` | `scope`: self | Agent's own cgroup v2 only |
| `cgroup.cpu` | `seconds` | `scope`: self | Cumulative `usage_usec` |
| `disk.io` | `bytes_per_second` | `device`, `direction`: read, write | 512-byte sectors per second |
| `net.rx`, `net.tx` | `bytes_per_second` | `interface` | Per interface, counter reset = gap |
| `uptime.s` | `seconds` | none | Since boot; a drop means reboot |
| `service.state` | `state` | `service`: alias | `1` up, `0` down; loopback probes only |
| `service.latency` | `milliseconds` | `service`: alias | Unavailable when the probe timed out |

Dimension labels are 1–128 printable ASCII characters without spaces. Values are
finite and non-negative, except that a signed value is not defined for any
current metric.

A cumulative counter that goes backwards is a reset, not a measurement: derived
rates become unavailable, and the counter itself is stored as the new reading.
Missing sources are unavailable, never zero.

## Compatibility

Adding a metric name, changing a unit or changing the canonical string requires
a new `schema` version and a new canonical prefix. Servers reject unknown
schemas rather than guessing. Agents send exactly one schema version.
