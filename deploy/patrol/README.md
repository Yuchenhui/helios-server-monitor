# Helios patrol collector (`deploy/patrol/`)

Local, read-only collector that runs as **root** from fixed systemd timers and
writes three sanitized JSON summaries for the unprivileged `helios-agent`
process. The agent sends them as the optional `patrol.fast` / `patrol.daily`
/ `patrol.security` fields of a signed report; the server stores the latest
value per node and kind. Nothing here talks to the network.

## Files

| File | Purpose |
| --- | --- |
| `helios-patrol.py` | Collector (Python 3.6+ / Debian 13 / EL8, stdlib only) |
| `helios-patrol-fast.service` / `.timer` | oneshot every 60s, timeout 60s |
| `helios-patrol-daily.service` / `.timer` | oneshot every hour (cache view), timeout 120s |
| `helios-patrol-security.service` / `.timer` | oneshot every 5 minutes, timeout 60s |
| `patrol.example.json` | Example `/etc/helios/patrol.json` |

## Runtime contract

- Runs as `root` (systemd `User=root`), fixed `PATH=/usr/sbin:/usr/bin:/sbin:/bin`,
  `LC_ALL=C`, no shell (`subprocess` argv lists only), no network sockets
  (`RestrictAddressFamilies=AF_UNIX AF_NETLINK`, no HTTP client code).
- Only allowlisted absolute binaries are executed: `docker`, `systemctl`,
  `journalctl`, `fail2ban-client`, `ufw`, `firewall-cmd`, `apt`, `dnf`, `yum`,
  `openssl`, `needs-restarting`. Every invocation has a per-command timeout and
  the whole run has a hard `--max-seconds` alarm (45s fast / 90s daily / 45s
  security). No `sudo` is used; the security timer is fixed to root and
  strictly read-only.
- Strictly read-only: no install/update commands, no `docker start/stop/exec`,
  no service changes, no config edits, no package-manager refresh. `dnf`/`yum`
  run with `-C` (offline cache only); `apt` uses `apt list --upgradable`
  against the existing lists. Daily refresh of package metadata remains the
  system's own policy (unattended-upgrades / dnf-automatic / cron).
- Output directory: `/run/helios` is created and enforced as `root:helios-agent`
  mode `0750` (group not writable). Output files are written to a temp file in
  the same directory, `fchmod 0640`, `fchown root:helios-agent`, fsynced, then
  atomically `os.replace`d:
  - `/run/helios/fast.json` — contains **only** the `fast` object
  - `/run/helios/daily.json` — contains **only** the `daily` object
  - `/run/helios/security.json` — contains **only** the `security` object
  - `/run/helios/.patrol-fast-state.json` — root:root `0600`, CPU delta state
    for `cpu_pct` (group cannot read it)
- If the `helios-agent` group does not exist the collector exits non-zero and
  writes nothing; it never falls back to a world-readable file.
- Unreadable/absent sources become `null`/`unknown`/omitted, never zero.
  No raw log lines, error strings, host paths, URLs or credentials are emitted.

## Wire mapping

### `fast` (≤ 24 KiB)

```json
{"observed_at":"2026-01-01T00:00:00Z","docker":"ok",
 "containers":[{"name":"demo-api","image":"demo:1","state":"running",
   "health":"healthy","restarts":0,"oom":false,
   "memory_bytes":400000,"cpu_pct":1.2}],
 "services":[{"name":"web.service","state":"active"}],"failed_units":0}
```

- `docker`: `ok` (daemon reachable, list read), `absent` (no docker binary),
  `unknown` (binary present but daemon/socket unreadable or inspect failed).
- Containers come from `docker ps -aq --no-trunc` (includes exited/dead
  containers) plus **one** `docker inspect --type container --format ...` call
  that selects only: id, name, image, state, health, restart count, OOM flag.
  No full `docker inspect` output, environment, labels, mounts or secrets are
  read into the collector.
- The inspect template uses `{{with index .State "Health"}}{{.Status}}{{else}}none{{end}}`
  rather than `.State.Health`: Docker 29 decodes `.State` as a map and the
  latter fails with `map has no entry for key Health` (rc=1 while stdout still
  contains partial rows) for containers without a `HEALTHCHECK`.
- `docker` is `ok` only when `docker ps` succeeds, `docker inspect` exits 0,
  and **every** requested ID is parsed exactly once with a valid name/row. Any
  non-zero exit (even with partial stdout), missing ID, malformed row,
  duplicate ID/name or invalid name yields `docker:"unknown"` and
  `containers:null` — a partial list is never reported as complete `ok`.
- `memory_bytes` comes from cgroup v2 `memory.current`; `cpu_pct` from the
  delta of `cpu.stat usage_usec` between runs (one core = 100). Both are
  **omitted** on the first run, on cgroup v1 hosts, on counter reset, or when
  the container's cgroup is unreadable. Paths tried:
  `/sys/fs/cgroup/system.slice/docker-<id>.scope/` then
  `/sys/fs/cgroup/docker/<id>/`.
- `services` is collected only for units listed in the config `services`
  whitelist (one batched `systemctl show` call); otherwise `null`.
  `failed_units` is the count from `systemctl --failed --no-legend` (null if
  systemctl is unavailable).
- Limits: 64 containers, 32 services. `containers`/`services` are `null` when
  not collected.

### `daily` (≤ 20 KiB)

```json
{"observed_at":"2026-01-01T00:00:00Z","manager":"apt","index_state":"ok",
 "index_age_hours":2.5,"pending":2,"updates":[{"name":"sample","version":"2.0"}],
 "events":[{"at":"2026-01-01T00:00:00Z","action":"install","name":"example","version":"1.2"}],
 "cert_days":35,"last_backup_age_hours":3.5,"ssh_failed":1,"banned":0,
 "firewall":"active","reboot_required":false,
 "repositories":[{"name":"security","state":"ok","age_hours":2.5}]}
```

- `observed_at`, `manager` (`apt|yum|unknown`), `index_state`
  (`ok|stale|unknown`) are always present; other fields are `null` when
  unobserved.
- `index_age_hours`: age of the **oldest** enabled repo index (apt
  `<URI prefix>_dists_<suite>_InRelease`, dnf/yum `repomd.xml`); null when no
  enabled index was found.
- `index_state`: evaluated **per enabled source**. For apt, each source line
  (`deb ... URI suite`) or deb822 URI+Suites pair is matched to its own
  `/var/lib/apt/lists/<URI prefix>_dists_<suite>_InRelease` (or `_Release`);
  another source's fresher file can never make a missing or expired source
  look `ok`. Each index uses its `Valid-Until` header when present, otherwise
  the conservative `repo_stale_hours` threshold (default **180 days / 4320h**).
  Overall: `stale` if any enabled repo is stale, `unknown` if any is missing or
  unreadable (or no source is configured), `ok` only when every enabled repo
  is ok. `index_age_hours` is the oldest enabled index age (null if none
  found). yum/dnf applies the same per-repo aggregation using each repo's
  cache (`<repoid>`/`<repoid>-<hash>/repodata/repomd.xml`).
- `pending` / `updates`: `apt list --upgradable` (local lists only) or
  `dnf -C -q check-update` / `yum -C -q check-update` (offline cache; exit 100
  = updates available). `pending` is the total count, `updates` lists up to 50
  sorted by name. Debian versions with `:`, `+`, `~`, `.`, `-` and package
  arch suffixes (`pkg:amd64`) are handled; names are emitted without arch.
- `events`: last 50 package changes (newest first) parsed from
  `/var/log/dpkg.log` (+ `.1`) or `/var/log/dnf.log` / `/var/log/yum.log`.
  `action` is `install|upgrade|remove`; times are UTC `...Z`. `null` when no
  local history file exists.
- `repositories`: apt aliases derived from source filenames
  (`/etc/apt/sources.list` → `sources`, `*.list`/`*.sources` stems, suffixed
  `-2`, `-3` when one file defines several sources) with per-source
  `InRelease` age/state; yum/dnf aliases from `[repo]` section names in
  `/etc/yum.repos.d/*.repo` with per-repo cache age when present. Aliases are
  sanitized to `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` (no colon), never URLs or
  credentials. Up to 32 entries.
- `cert_days`: minimum whole days to expiry across PEM files in config
  `cert_paths`; negative values are kept for already-expired certificates
  (the wire contract bounds `cert_days` to `[-1e6, 1e6]`); `null` when no path
  is configured or readable. Uses stdlib `ssl._ssl._test_decode_cert`, falling
  back to `openssl x509 -enddate`.
- `last_backup_age_hours`: age of the newest regular file under config
  `backup_paths` (files, directories, or globs); `null` if nothing matches.
- `ssh_failed`: from `journalctl -u ssh -u sshd -o cat` over the last 24h
  (read-only). Counts only lines starting with `Invalid user` and lines
  starting with `Failed password` that are **not** `Failed password for
  invalid user` (avoids double counting the pair). Empty journal output is
  not reliable evidence of zero failures → `null`; only non-empty output with
  no matching lines yields `0`. Only the count is emitted.
- `banned`: `fail2ban-client status sshd` → `Currently banned`; `null` when
  fail2ban or the `sshd` jail is absent.
- `firewall`: `ufw status` (active/inactive), else `firewall-cmd --state`,
  else `unknown`.
- `reboot_required`: `/var/run/reboot-required` presence for apt (false when
  absent), `needs-restarting -r` for yum/dnf when installed, else `null`.

### Size bounds and degradation

- `fast.json` ≤ 24 KiB, `daily.json` ≤ 20 KiB (sum ≤ 44 KiB, under the 64 KiB
  transport ceiling). If a payload exceeds its bound the collector degrades in
  this order: drop optional per-container fields, trim containers, trim
  services / events / updates / repositories, then drop optional fields; the
  mandatory keys (`observed_at`, `docker` / `manager`, `index_state`) are
  always preserved.
- Labels are validated against the exact regexes in
  `internal/protocol/patrol.go` (package/version/unit/repo/container/image);
  anything outside is sanitized or dropped rather than emitted. In particular:
  - container names outside the pattern are skipped (cannot be represented
    safely); image references with `@sha256:` digests are normalized (digest
    stripped) and fall back to `"unknown"` when unsafe (credentials, scheme,
    whitespace); registry ports (`host:5000/...`) are valid and preserved;
    tag case is preserved while the repository part is lowercased; the
    container keeps its state/health so the rest of `fast` stays valid;
  - package names strip `:arch`; versions keep Debian `: + ~ . -` and RPM
    release underscores (e.g. `2.9.1-1.el8_9`);
  - repo aliases never contain a colon.
- Numeric fields are clamped to the contract bounds (`memory_bytes` ≤ 2^50,
  `cpu_pct` ≤ 1e6, `age_hours`/`last_backup_age_hours` ≤ 1e6, `cert_days` in
  `[-1e6, 1e6]`, non-negative counts).

### `security` (≤ 16 KiB)

```json
{"observed_at":"2026-01-01T00:00:00Z","status":"complete",
 "firewall":"active","firewall_source":"ufw-service",
 "ssh":{"failed_1h":0,"failed_24h":1,"invalid_24h":1,
        "password_failed_24h":0,"accepted_24h":2,"unique_sources_24h":1},
 "sources":[{"name":"fail2ban:sshd","status":"complete","count":1,
             "ips":["192.0.2.23"]}]}
```

- Runs from its own 5-minute root timer; `fast`/`daily` payloads are
  unchanged.
- `status` is `complete|partial|unknown` and describes **banned-IP
  coverage only**. `complete` requires at least one source, every source
  `complete`, and accurate counts. `unknown` means no usable coverage (no
  sources or all unknown); any mixed/truncated/unreadable source yields
  `partial`. Counts are `null` when unobserved, never fabricated zero.
  A complete empty list is downgraded to `partial` when the firewall service
  is inactive or its state is unknown.
- `firewall` is `active|inactive|unknown` and `firewall_source` is
  `ufw-service|firewalld-service|unknown`. This is **systemd service-state
  evidence** (`systemctl show` `LoadState`/`ActiveState`), not proof that the
  kernel ruleset was verified. No `CAP_NET_ADMIN`, no `ufw status` and no
  network access are used here. Daily `firewall` keeps command evidence first
  and, under restricted permissions, falls back to `/etc/ufw/ufw.conf`
  `ENABLED` plus the same systemd service state (service-level annotation).
- `sources` is always an array. Names are `fail2ban:<jail>`,
  `singbox-protect`, or `ufw-config`; at most 32 sources and 512 IPs per
  source. IPs are deduplicated IPv4/IPv6 literals only (no CIDR/zone/space/
  brackets). A source is `complete` only when fully read with valid tokens;
  invalid tokens or >512 IPs mark it `partial` while `count` keeps the total.
  Unreadable/absent-daemon cases that are observable become an `unknown`
  source (`fail2ban:unknown` when the daemon status itself fails); absent
  fail2ban binary/UFW config files simply produce no source.
- **fail2ban**: `fail2ban-client status` enumerates every jail, then one
  `fail2ban-client status <jail>` per jail reads `Currently banned` and
  `Banned IP list`. The `Currently banned` counter is compared with the
  deduplicated parsed valid-IP count; a mismatch (duplicates, invalid tokens,
  truncation) is never `complete` (marked `partial`), and a missing
  `Currently banned` line is `unknown`. `Currently banned: 0` with no list
  line is a confirmed empty complete source; a non-zero counter without a
  list is `unknown`. Jail names are validated before use. If more jails than
  the source cap fit, a `fail2ban:truncated` partial source marks the gap.
- **UFW config (`ufw-config`)**: parses `/etc/ufw/user.rules` and
  `/etc/ufw/user6.rules` (config evidence only, not live kernel rules). Only
  active `-A ufw-user-input|ufw6-user-input -s <single IP>[/32|/128] -j
  DROP|REJECT` lines count. `allow`, port/proto/interface/destination
  matches, `any`, `0.0.0.0/0`, CIDR prefixes other than /32 or /128, and lines
  with extra match options are **never** counted. The config is consulted
  only when the UFW service state is `active` (`firewall_source=ufw-service`);
  when UFW is inactive or its service state is unknown, historical config
  denies are **not** published as current bans — an existing rules file
  yields an `unknown` `ufw-config` source with no IPs (never a complete empty
  list). Existing but unreadable file → `unknown`.
- **singbox-protect**: only when `/etc/helios/patrol.json` sets
  `"singbox_ledger": true`; reads the fixed path
  `/opt/singbox-protect/blocked_ips` (one IP per line, first token; `#`
  comments allowed). Never accepts a configurable path.
- **File truncation**: UFW rules files and the singbox ledger are read with a
  2 MiB + 1 byte bound; a file longer than 2 MiB is treated as truncated and
  yields an `unknown` source with `count:null`, `ips:[]` instead of a partial
  list. (Security output itself is capped at 16 KiB; see below.)
- **SSH counters**: one bounded `journalctl --no-pager -q -o short-unix
  --since @<now-86400> --until @<now> -n 5000 -u ssh -u sshd` read with a 15s
  timeout. `failed_1h`/`failed_24h` count lines whose message starts with
  `Invalid user` or `Failed password` excluding `Failed password ... for
  invalid user`; `invalid_24h` and `password_failed_24h` split those two
  classes; `accepted_24h` counts `Accepted ` lines; `unique_sources_24h` is
  the number of distinct valid source IPs in failure lines. These are line
  counts, not attack counts. Any non-zero exit, timeout, empty output,
  >5000 lines, byte truncation or malformed timestamp returns all-null SSH
  fields. Only counts leave the collector; usernames and raw lines are never
  written. Failure-log sources are **not** treated as banned.
- **Size bound**: `security.json` ≤ 16 KiB. On overflow the collector sets
  `status:"partial"`, preserves every source's `count` (and SSH counters),
  clears IP lists, and marks sources that had IPs `partial`; export is then
  not allowed by the server because coverage is incomplete. A complete empty
  IP list is only possible when the service is active and the readable source
  is confirmed empty (for example UFW active with no qualifying deny rules).
  Service `inactive`/`unknown` never produces a `complete` empty list.
- No historical IP list is retained: each run atomically replaces
  `security.json` with the latest snapshot. The server keeps only the latest
  value and must not store IPs in summaries/logs/errors/SSE.

## Configuration (`/etc/helios/patrol.json`, optional)

```json
{
  "services": ["ssh.service", "cron.service"],
  "cert_paths": ["/etc/ssl/certs/example.pem"],
  "backup_paths": ["/var/backups"],
  "index_stale_hours": 4320,
  "repo_stale_hours": 4320,
  "singbox_ledger": false
}
```

Missing or malformed config falls back to safe defaults: no services
(`services: null`), no cert/backup paths, 180-day thresholds (4320h), and
`singbox_ledger: false`. Paths must be absolute; unit names and repo aliases
are validated. `singbox_ledger` must be the JSON boolean `true` to enable; a
string path is ignored.

## Unsupported / platform notes

- **cgroup v1**: no container `memory_bytes` / `cpu_pct` (omitted); `docker`
  state/list still works.
- **Docker absent**: `docker:"absent"`, `containers:[]`. **Docker binary
  present but socket unreadable**: `docker:"unknown"`, `containers:null`.
- **No systemd**: `services:null`, `failed_units:null`.
- **No journald**: `ssh_failed:null`.
- **No fail2ban / no `sshd` jail**: daily `banned:null`; security emits no
  fail2ban source when the binary is absent, or `fail2ban:unknown` when the
  daemon status is present but unreadable.
- **Neither ufw nor firewalld**: daily `firewall:"unknown"`; security
  `firewall:"unknown"`, `firewall_source:"unknown"`.
- **Security source coverage**: `ufw-config` is omitted when neither UFW user
  rules file exists; an existing file with UFW inactive/unknown or an
  unreadable/truncated file yields `unknown` (no historical config IPs are
  published). `singbox-protect` appears only when explicitly enabled, and is
  `unknown` when the fixed ledger is unreadable/truncated. UFW config
  evidence does not claim live kernel rule verification.
- **No package manager detected**: `manager:"unknown"`, `index_state:"unknown"`,
  other package fields `null`.
- **EL8 Python 3.6** is supported; no external modules, no f-string-only
  syntax assumptions beyond 3.6, no `subprocess` 3.7 kwargs.
- `cert_days` and `last_backup_age_hours` require local configuration; they
  are not guessed from arbitrary filesystem locations.
- No active notifications are sent; the data is in-dashboard only.

## Concurrency and lifetime

- `fast`, `daily` and `security` timers may fire at the same time (all at
  boot). Each run creates `/run/helios` with `makedirs(exist_ok=True)` and
  re-applies `root:helios-agent 0750` idempotently; none touches the others'
  output.
  Temp files carry the process id (`.<name>.tmp.<pid>`) and are atomically
  renamed, so concurrent writers never corrupt a JSON file.
- The units do **not** set `RuntimeDirectory=` and have no `ExecStopPost`
  cleanup: `/run/helios/*.json` stays on disk after the oneshot exits so the
  unprivileged agent can read it. The files disappear only on reboot (tmpfs)
  or if an operator removes them.
- Units grant no network capabilities (`CAP_NET_ADMIN` is absent from
  `CapabilityBoundingSet=` and `RestrictAddressFamilies=AF_UNIX AF_NETLINK`).

## Install (on a monitored host, as root)

```
install -d -m 0755 /usr/local/lib/helios/patrol
install -m 0755 deploy/patrol/helios-patrol.py /usr/local/lib/helios/patrol/helios-patrol.py
install -d -m 0755 /etc/helios
install -m 0644 deploy/patrol/patrol.example.json /etc/helios/patrol.json   # edit first
install -m 0644 deploy/patrol/helios-patrol-*.service deploy/patrol/helios-patrol-*.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now helios-patrol-fast.timer helios-patrol-daily.timer helios-patrol-security.timer
```

The agent opts in with `"patrol_dir": "/run/helios"` in `/etc/helios/agent.json`.

## Tests

Synthetic fixtures only; no real host, root or production command is run:

```
python3 -m unittest discover -s deploy/patrol/tests -v
```
