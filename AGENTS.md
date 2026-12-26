# Working on Helios Server Monitor

This is an independent, MIT-licensed Linux monitoring project. Read [README.md](README.md) and the [implementation plan](docs/implementation-plan.md) before changing behavior. The plan is a backlog, not authorization to implement every phase. At scaffold stage there is no build, package manager lockfile or test runner.

## Keep observation separate from administration

- Agents initiate outbound HTTPS requests. They never listen, open a shell, execute a process, accept remote settings, install updates or connect to the Docker socket. Do not add such capabilities behind flags.
- Run as a dedicated unprivileged user. Read only allowlisted counters. Treat inaccessible data as unavailable, never as a reason to escalate privileges. Support cgroup v2 for container metrics; do not build a v1 compatibility layer.
- The receiver acknowledges reports; it does not issue tasks. Disable redirects for authenticated reports. Bound request duration, response reads, retry rate and memory during outages.
- Keep the web UI and read API on the private side. Only the exact ingestion route belongs on the external reverse proxy. No public dashboard, remote terminal, service restart or package management endpoints.

## Protect data and identity

- Use pseudonymous node IDs and separate, revocable per-node credentials. Keep agent credentials distinct from operator authentication. Require TLS verification and signed reports; use established cryptographic libraries.
- Authenticate the original bounded body before trusting its contents. Bind identity, time and nonce to the request. Reject mismatched nodes, stale requests and replays, including concurrent duplicates. Never log secrets or raw signed requests.
- Do not collect login events, usernames, full command lines, environment variables, real hostnames or network addresses by default. Do not import raw maintenance logs. Inspection integration accepts an explicit allowlist of derived fields only.
- Use synthetic fixtures. No live inventory, private repository references, connection strings, local paths, key material or operational screenshots in Git, issues or release assets.

## Design and changes

- Keep entry points thin. The shared wire contract belongs in `internal/protocol/`; do not couple collectors to SQLite or browser types. Document units, counters, timestamps, optional fields and compatibility before changing the contract.
- Record both observation time and server receipt time. Use UTC for storage and wire timestamps. Do not turn resets, missing intervals or failed probes into successful zero measurements.
- Prefer Go's standard library and SQLite. Avoid extra infrastructure and new dependencies unless the task needs them. Keep the English UI responsive, keyboard-accessible and explicit about stale or partial data.
- Work on the requested milestone only. Do not copy third-party code without checking its license and preserving required notices. Do not connect to real hosts, install tools, publish artifacts or deploy without specific authorization.

## Verification and handoff

- Once code exists, format touched Go files with `gofmt` and run the narrowest relevant Go tests. For ingestion changes cover valid reports, malformed bodies, wrong identities, duplicate delivery and clock skew. For collectors use fixtures including missing files and counter resets.
- For storage changes verify migrations and retention against a disposable database. For UI changes use the scripts defined in `web/package.json` once available, then inspect rendering with synthetic online, stale and empty states.
- For documentation-only changes, verify relative links, path casing and absence of private data. Do not invent commands or report unrun tests as passing.
- State what changed, what was checked and what remains unverified. Use Conventional Commits when a commit is requested. Preserve unrelated work.
