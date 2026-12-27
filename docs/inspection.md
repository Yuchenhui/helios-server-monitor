# Daily inspection import

A daily inspection is a **staged, sanitized digest**. It enters the server
through a local CLI run by the operator, not through the agent and not over
HTTP. There is no write route for it: the only internet-facing write path
remains the signed 15s report.

## Why a separate path

The 15s agent is push-only and unprivileged. A real host inspection needs
package managers, service managers and configuration reads, which the agent is
forbidden to touch by design. Rather than widen the agent's authority, an
inspection runs wherever the operator already runs it, is reduced to permitted
aggregates, and the digest is imported as a file.

## Scope, stated plainly

The permitted vocabulary below is **14 aggregate signals**, not a full
inspection. A real host audit covers far more checks (package inventories,
config drift, per-service units, certificate chains, and so on). A Helios
summary must never be presented as "the whole inspection passed";

- every API response carries `coverage_pct` = present checks / 14;
- the list and detail responses carry a `note` saying it is a sanitized digest;
- totals are computed from the checks actually present. Nothing in the code or
  the schema assumes a fleet-wide check count.

## File format

One summary object, or an array of them for a fleet:

```json
{
  "schema": 1,
  "node_id": "node-alpha",
  "observed_at": "2026-12-26T02:00:00Z",
  "checks": [
    {"id": "pkg.security", "status": "fail", "value": 2, "unit": "count"},
    {"id": "backup.last_age", "status": "pass", "value": 14, "unit": "hours"},
    {"id": "img.critical_cve", "status": "unknown"}
  ]
}
```

Import:

```sh
helios-server -config /etc/helios/server.json -import-inspection digest.json
helios-server -config /etc/helios/server.json -import-inspection digest.json -dry-run
```

`-dry-run` validates the whole file and reports the insert/skip counts without
writing (the transaction is rolled back).

## Permitted checks

| Check | Unit | Value | Meaning |
| --- | --- | --- | --- |
| `pkg.upgradable` | count | required | Available package upgrades |
| `pkg.security` | count | required | Security-classified upgrades |
| `pkg.held` | count | required | Held / pinned packages |
| `img.outdated` | count | required | Outdated container images |
| `img.critical_cve` | count | required | Images with critical findings |
| `cert.expiring` | count | required | Certificates inside the renewal window |
| `backup.stale` | count | required | Backups older than policy |
| `backup.last_age` | hours | required | Age of the newest verified backup |
| `sec.fail2ban` | state | optional | Detected and enabled |
| `sec.sshd_config` | state | optional | Matches the hardening baseline |
| `repo.unreachable` | count | required | Mirrors that failed to answer |
| `svc.failed` | count | required | Failed units |
| `fs.disk_pressure` | count | required | Filesystems above the pressure line |
| `time.drift` | seconds | required | Signed offset from the reference clock |

Statuses: `pass`, `fail`, `unknown`. An `unknown` check must not carry a value,
because a number next to "unknown" reads as a result. `value` is a single
finite number; only `time.drift` may be negative.

## Rejected input

The importer refuses the whole file, not the offending record:

- any unknown field (so a private detail fails loudly instead of being dropped);
- any check id outside the table above;
- a node id that is not an anonymous label: dots (hostnames), address shapes
  and paths are rejected by the same pattern the agent uses;
- free text: the schema has no field for it, so an attempt appears as an
  unknown field and is rejected;
- duplicate check ids, duplicate (node, observed_at) entries in one file;
- `observed_at` that is not UTC;
- values on an `unknown` status, negative counts, wrong units, non-finite
  numbers.

## Storage semantics

- Unique per `(node_id, observed_at)`. Re-importing the same day is a no-op;
  an edited file does not silently rewrite stored evidence.
- A batch is one transaction: if any record is invalid, nothing is written.
- `imported_at` records when the operator imported it; `observed_at` stays the
  host's observation time, so a late import is visibly late.

## Explicitly out of scope

No real hostname, address, domain, account, path, log line, package name or
certificate subject is accepted or stored. The digest carries counts and
states only. Imports are performed with synthetic files in local tests; nothing
in this repository reads a private project or backup.
