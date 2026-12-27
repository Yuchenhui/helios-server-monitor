# Helios Server Monitor

Helios is a planned, self-hosted monitor for a small fleet of Linux servers. It should answer three questions at a glance: **Which hosts are reachable? What changed? How fresh is the evidence?** Administration stays in SSH, outside the dashboard.

**Status: MVP implemented, not yet validated on production hardware.** The agent, the receiver, SQLite storage, retention and the embedded dashboard exist and are covered by tests; the resource budgets and the soak in the plan are still unmeasured. Start with the [implementation plan](docs/implementation-plan.md) and the [failure matrix](docs/failure-matrix.md).

## Build and test

```sh
npm --prefix web ci          # pinned frontend dependencies
npm --prefix web run build   # produces web/dist, which Go embeds
make build                   # bin/helios-agent and bin/helios-server
make check                   # go vet and the full test suite
```

The frontend build must run before `make build`: `go:embed` refuses to compile a
server without the dashboard bundle.

## How it will work

```text
Linux nodes                   Monitoring host
┌─────────────────┐           ┌──────────────────────────────────────┐
│ Go agent        │  HTTPS    │ Reverse proxy: report endpoint only  │
│ local counters  ├── POST ──►│          │                           │
│ every 15 s      │◄── 204 ───┤          ▼                           │
└─────────────────┘           │ Go server on loopback ─── SQLite     │
                              │          │                           │
                              │ Embedded dashboard + read API + SSE   │
                              └──────────┬───────────────────────────┘
                                         │ private SSH tunnel
                                      Browser
```

The name comes from Helios, the Greek sun god who watched over the world from the sky. The dashboard observes the fleet; it cannot operate it.

### First useful release

- A non-root agent reports CPU, memory, disk, network and uptime. Nodes need outbound HTTPS, not a new inbound listener.
- Optional loopback HTTP checks report service health without publishing the service or forwarding its response body.
- A Go server accepts signed reports at `POST /api/v1/reports`, stores samples in SQLite and serves an embedded English dashboard built with Vue 3, TypeScript and ECharts.
- A single administrator can inspect the fleet, open a node's history and see when its last report arrived. A stale or missing sample must never look like zero load.
- Server-sent events carry updates to the browser. Agents never subscribe to a command stream.

### Later, without turning Helios into a control panel

Add Linux pressure metrics, cgroup v2 container statistics, systemd service state and a separate import path for sanitized inspection summaries. Missed reports mean **telemetry is stale**; they do not establish that the application is down.

## Trust boundaries

| Boundary | Intended behavior |
| --- | --- |
| Node → server | Verify TLS, authenticate each node separately, reject replays and acknowledge accepted samples with an empty `204`. Never interpret responses as instructions. |
| Internet → receiver | Expose only the report route on the existing HTTPS ingress. Restrict sources where feasible and bound request sizes and rates. |
| Operator → dashboard | Loopback by default, private tunnel and authenticated session. No public status page, signup or administrative shell. |
| Agent → host | Read approved counters only. No root requirement, Docker socket, shell execution, self-update, login records or command-line capture. |

A push design avoids new inbound ports on monitored nodes. The receiver is still an exposed application endpoint and must be protected independently. Metrics are sensitive even when credentials are absent.

## Repository map

| Path | Responsibility |
| --- | --- |
| `cmd/agent/`, `cmd/server/` | Two Go entry points |
| `internal/collector/` | Linux counters, units and sample deltas |
| `internal/protocol/` | Versioned report format and signing contract |
| `internal/auth/` | Node verification and administrator sessions |
| `internal/storage/` | SQLite schema, queries and retention |
| `internal/api/` | Ingestion, private reads and browser event stream |
| `web/` | Dashboard sources |
| `deploy/` | systemd units, ingress example and node/server setup, without live credentials |
| `docs/` | Implementation roadmap and design decisions |

## Budgets to validate

The initial targets are an agent RSS of at most 15 MiB, mean agent CPU of at most 0.5% of one core and server RSS of at most 150 MiB. Measure them under a documented workload before making performance claims. The planned retention windows are 48 hours of raw data, 30 days of minute aggregates and one year of hourly aggregates.

## Contributing

Read [AGENTS.md](AGENTS.md) for project conventions. Use synthetic examples and fixtures. Never submit production addresses, credentials, logs or database snapshots.

## License

[MIT](LICENSE)
