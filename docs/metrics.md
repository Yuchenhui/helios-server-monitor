# Metric reference

Every metric is optional. A field that could not be read is `available: false`
and carries no value; a counter that went backwards is a reset and the derived
rate is unavailable. Neither case is ever rendered as zero.

## Host telemetry (every 15s)

| Metric | Unit | Dimensions | Source | Notes |
| --- | --- | --- | --- | --- |
| `cpu.pct` | pct | `mode`: total, user, system, iowait, idle, steal | `/proc/stat` | Deltas over the sample window. `total` excludes idle and iowait. |
| `load.avg` | count | `window`: 1, 5, 15 | `/proc/loadavg` | Raw run-queue average, not normalised by CPU count. |
| `mem.bytes` | bytes | `measure`: total, available, free, used, cache, buffers, swap_total, swap_used, swap_free | `/proc/meminfo` | `used = MemTotal - MemAvailable`; `cache = Buffers + Cached + SReclaimable`. |
| `mem.used` | bytes | `measure`: used, cache, swap_used | `/proc/meminfo` | Legacy duplicate of three `mem.bytes` series. |
| `disk.bytes` | bytes | `mount`, `measure`: total, used, free, avail | `statfs` | Same fields `df` prints. |
| `disk.used.pct` | pct | `mount` | `statfs` | See the definition below. |
| `disk.inodes` | count | `mount`, `measure`: total, used, free | `statfs` | Absent on filesystems without inodes. |
| `disk.inodes.pct` | pct | `mount` | `statfs` | Rounded up, like `df -i`. |
| `disk.io` | bytes/s | `device`, `direction`: read, write | `/proc/diskstats` | 512-byte sectors per second; partitions and loop devices excluded. |
| `net.rx`, `net.tx` | bytes/s | `interface` | `/proc/net/dev` | Derived rate; loopback excluded by default. |
| `net.bytes` | bytes | `interface`, `direction`: rx, tx | `/proc/net/dev` | Cumulative counter. |
| `net.drops` | count | `interface`, `direction`: rx, tx | `/proc/net/dev` | Cumulative counter. |
| `net.tcp` | count | `measure`: retrans_segs, out_segs | `/proc/net/snmp` | Cumulative; columns found by header name. |
| `net.tcp.retrans.pct` | pct | none | derived | Delta retransmits over delta segments sent. Unavailable when either delta is negative or no segments were sent. |
| `psi.avg` | pct | `resource`: cpu, memory, io; `scope`: some, full; `window`: 10, 60, 300 | `/proc/pressure/*` | Only published scopes exist: `cpu` has no `full`. |
| `cgroup.mem` | bytes | `scope`: self | `/sys/fs/cgroup/memory.current` | The agent's own cgroup only. |
| `cgroup.cpu` | seconds | `scope`: self | `/sys/fs/cgroup/cpu.stat` | Cumulative `usage_usec`. |
| `uptime.s` | seconds | none | `/proc/uptime` | A drop means the host rebooted. |
| `service.state` | state | `service` | local probe | `1` up, `0` down; loopback targets only. |
| `service.latency` | ms | `service` | local probe | Unavailable when the probe failed. |

## Disk usage definition

`disk.used.pct` follows `df`, not a naive used/size:

```
used  = blocks - bfree        (blocks reserved for root are not "used")
avail = bavail                (what an unprivileged writer can use)
pct   = ceil(used / (used + avail) * 100)
```

Rounding up means a filesystem with any non-zero usage shows at least 1%, which
is what `df` prints.

**Historical difference.** Series recorded before this definition used
`(blocks - bavail) / blocks`, which counts reserved blocks as used and could
exceed the `df` value. A chart spanning the change shows a step; the step is a
definition change, not a disk event. Old rows are not rewritten, because
rewriting would fabricate measurements the host never made.

## Counter resets

A cumulative counter going backwards means the kernel counter was reset
(interface recreated, namespace change, `nsenter` into a fresh netns). Helios
marks the derived rate unavailable for that sample and stores the counter's new
value. It never emits a negative rate and never treats the reset as zero
traffic.

## cgroup scope

`cgroup.mem` and `cgroup.cpu` describe the cgroup the agent runs in, labelled
`scope: self`, which is what an unprivileged process can read. Per-container
coverage is explicitly out of scope: it would need a privileged view or the
container runtime socket, both of which Helios refuses. An agent inside a
container therefore reports its own cgroup and the host counters it can read,
and never claims to summarise sibling containers.

## Not collected

Deliberately absent: process lists, command lines, environment, open sockets,
log contents, per-user activity, container inventories, and anything requiring
root. The agent has no capability to read them and no protocol field to send
them.
