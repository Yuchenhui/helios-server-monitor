# Deploying a node

The agent is the only process on a monitored host. It needs outbound HTTPS and
read access to the counters under `/proc`. It never listens, never runs a
command, never updates itself and never accepts remote settings.

## Onboarding

1. Create the unprivileged account and directory layout: a dedicated
   `helios-agent` system user, `/etc/helios/` root-owned, and the agent binary
   at `/usr/local/bin/helios-agent`.
2. Generate a 32-byte node key with the host CSPRNG (`openssl rand -hex 32` is
   sufficient), write it to `/etc/helios/node.key` with mode `0600`, and
   register the same key with the server administrator out of band. The key is
   never sent anywhere except inside request signatures.
3. Copy `agent.example.json` to `/etc/helios/agent.json` and set `node_id`,
   `endpoint`, the key path and the local probes. Loopback probes only:
   non-loopback targets are rejected at startup.
4. Validate without starting: `helios-agent -config /etc/helios/agent.json
   -check-config` prints `config ok` or a specific error.
5. Install `helios-agent.service`, then enable and start it. The unit runs
   non-root with no capabilities, a read-only filesystem view and a system call
   allowlist.

## Steady state

- The agent posts one report every `interval_seconds` (default 15s) and expects
  `204`. Failures are retried with jittered backoff from a bounded in-memory
  queue; samples older than `queue_max_age_seconds` are dropped and counted.
- A restart may lose buffered samples. That shows up as a gap, never as a zero.
- Logs go to the journal. Expect one line per retry, not one per success.

## Revocation

Delete the node's key record on the server. From that moment every request
from the node fails with the same response as a bad signature. Then stop and
remove the agent on the host, and remove `/etc/helios/node.key`.

Revocation does not delete history. Old samples stay readable, which is what
makes an outage auditable; the node is simply no longer able to add to it.

## Failure expectations

| Situation | Expected behavior |
| --- | --- |
| Server unreachable or DNS broken | Retry with backoff; queue fills to its byte bound, then drops oldest |
| TLS chain invalid | Connection refused by the agent; nothing is sent |
| Clock skewed beyond 300s | Server answers `401`; the agent logs and keeps the sample dropped |
| Key revoked | `401` until the operator stops the agent |
| Host reboot with buffered samples | Buffer is lost; the chart shows the gap |

# Running the server

The server holds the SQLite file, accepts signed reports and serves the private
console on loopback. It never exposes a shell, restart or configuration route.

## First start

1. Create a `helios` system user and the data directory the unit expects.
2. Generate the administrator hash and write it to `/etc/helios/admin.hash`
   (mode `0600`):
   `helios-server -hash-password` reads one line from stdin and prints the
   encoded hash. The plaintext password never touches disk.
3. Copy `server.example.json` to `/etc/helios/server.json`. `listen` must be a
   loopback address; the server refuses to start otherwise.
4. Register each node with its out-of-band key:
   `helios-server -config /etc/helios/server.json -register-node node-alpha
   -key-file /etc/helios/node-alpha.key`.
   Revoke with `-revoke-node node-alpha`; history stays readable.
5. Install `helios-server.service` and start it. The unit inherits a read-only
   filesystem view except `/var/lib/helios`.

## Reaching the console

The console is not published. Forward the loopback port over SSH and open the
forwarded address locally. The session cookie is HttpOnly and SameSite=Strict;
there is no public login page and no CORS surface.

Only the report route is proxied from the internet. The example
`report-endpoint.nginx.conf` returns 404 for everything except
`POST /api/v1/reports`, so the console and read API cannot be reached through
the ingress at all.

## Maintenance

`maintenance_seconds` (default 60) drives rollups and retention. Rollups commit
before any prune; a maintenance failure is logged as an error and retried on
the next tick. Raw samples are kept for 48 hours, minute aggregates for 30 days
and hourly aggregates for one year.
