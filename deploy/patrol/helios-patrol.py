#!/usr/bin/python3
"""Helios patrol collector.

Runs as root from a local systemd oneshot timer.  Reads local, read-only
sources only, never opens a network socket, never runs a shell, and writes
sanitized summaries for the unprivileged agent:

  /run/helios/fast.json     -> fast object only     (root:helios-agent 0640)
  /run/helios/daily.json    -> daily object only    (root:helios-agent 0640)
  /run/helios/security.json -> security object only (root:helios-agent 0640)

Compatible with Debian 13 (Python 3.11+) and EL8 (Python 3.6).  Standard
library only.

Exit codes: 0 on success (even when sources are unreadable; the payload then
marks them unknown/null), non-zero only on configuration/runtime failure such
as a missing helios-agent group.
"""

import argparse
import calendar
import errno
import glob
import ipaddress
try:
    import grp
except ImportError:  # non-POSIX (test runners on Windows)
    class _GrpShim(object):
        @staticmethod
        def getgrnam(name):
            raise KeyError(name)
    grp = _GrpShim()
import json
import math
import os
import re
import signal
import ssl
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

VERSION = "1.0.0"

FAST_LIMIT = 24 * 1024
DAILY_LIMIT = 20 * 1024
SECURITY_LIMIT = 16 * 1024
TOTAL_LIMIT = 64 * 1024

FIXED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
FIXED_ENV = {"PATH": FIXED_PATH, "LC_ALL": "C", "LANG": "C"}
OUTPUT_MAX = 256 * 1024

MAX_CONTAINERS = 64
MAX_SERVICES = 32
MAX_UPDATES = 50
MAX_EVENTS = 50
MAX_REPOS = 32
MAX_CERT_PATHS = 32
MAX_BACKUP_PATHS = 32
MAX_SECURITY_SOURCES = 32
MAX_SOURCE_IPS = 512
JOURNAL_MAX_LINES = 5000
# Keep the SSH query bounded, but do not spend its budget on disconnect and
# session messages. Both windows include Accepted as a positive control.
SSH_EVENTS = "--grep=^(Accepted |Invalid user |Failed password )"
JOURNAL_MAX_BYTES = 2 * 1024 * 1024
SECURITY_FILE_MAX = 2 * 1024 * 1024

BINARIES = {
    "docker": ["/usr/bin/docker", "/usr/local/bin/docker"],
    "systemctl": ["/usr/bin/systemctl", "/bin/systemctl"],
    "journalctl": ["/usr/bin/journalctl", "/bin/journalctl"],
    "fail2ban-client": ["/usr/bin/fail2ban-client"],
    "ufw": ["/usr/sbin/ufw", "/usr/bin/ufw"],
    "firewall-cmd": ["/usr/bin/firewall-cmd"],
    "apt": ["/usr/bin/apt"],
    "dnf": ["/usr/bin/dnf"],
    "yum": ["/usr/bin/yum"],
    "openssl": ["/usr/bin/openssl"],
    "needs-restarting": ["/usr/bin/needs-restarting"],
}
ALLOWED_COMMANDS = frozenset(BINARIES.keys())

# Safe identifier character sets.  These mirror internal/protocol/patrol.go
# exactly; anything outside is sanitized or dropped rather than emitted.
RE_PKG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$")
RE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$")
RE_UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$")
RE_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RE_CONTAINER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
RE_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,190}(:[0-9]{1,5})?(/[a-z0-9][a-z0-9._/-]{0,190})?(:[A-Za-z0-9._-]{1,128})?$")
RE_JAIL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

DOCKER_STATES = frozenset(["created", "running", "paused", "restarting",
                           "removing", "exited", "dead"])
HEALTH_STATES = frozenset(["none", "starting", "healthy", "unhealthy"])
SERVICE_STATES = frozenset(["active", "inactive", "failed", "activating",
                            "deactivating", "reloading"])
FIREWALL_STATES = frozenset(["active", "inactive", "unknown"])
INDEX_STATES = frozenset(["ok", "stale", "unknown"])

# Without a Valid-Until header, index/repo metadata older than 180 days is
# considered stale (conservative threshold agreed with the wire contract).
DEFAULT_STALE_HOURS = 180.0 * 24.0

DEFAULT_CONFIG = {
    "services": None,          # list of allowlisted unit names, or None
    "cert_paths": [],          # absolute paths to PEM certificates
    "backup_paths": [],        # absolute file/dir/glob paths (newest mtime)
    "index_stale_hours": DEFAULT_STALE_HOURS,
    "repo_stale_hours": DEFAULT_STALE_HOURS,
    "singbox_ledger": False,   # opt-in: read /opt/singbox-protect/blocked_ips
}

DEFAULT_PATHS = {
    "dpkg_status": "/var/lib/dpkg/status",
    "apt_lists": "/var/lib/apt/lists",
    "apt_sources": "/etc/apt/sources.list",
    "apt_sources_d": "/etc/apt/sources.list.d",
    "dpkg_log": "/var/log/dpkg.log",
    "dnf_cache": "/var/cache/dnf",
    "yum_cache": "/var/cache/yum",
    "dnf_log": "/var/log/dnf.log",
    "yum_log": "/var/log/yum.log",
    "yum_repos": "/etc/yum.repos.d",
    "reboot_required": ["/var/run/reboot-required", "/run/reboot-required"],
    "cgroup_root": "/sys/fs/cgroup",
    "ufw_user_rules": "/etc/ufw/user.rules",
    "ufw_user6_rules": "/etc/ufw/user6.rules",
    "ufw_conf": "/etc/ufw/ufw.conf",
    "singbox_ledger": "/opt/singbox-protect/blocked_ips",
}

# Docker 29 decodes .State as a map; .State.Health errors with "map has no
# entry for key Health" when a container has no HEALTHCHECK (rc=1 while stdout
# still contains partial rows).  index/with handles the missing key cleanly.
INSPECT_FMT = ("{{.Id}}\t{{.Name}}\t{{.Config.Image}}\t{{.State.Status}}\t"
               "{{with index .State \"Health\"}}{{.Status}}{{else}}none{{end}}\t"
               "{{.RestartCount}}\t{{.State.OOMKilled}}")


# --------------------------------------------------------------------------
# Time helpers
# --------------------------------------------------------------------------

def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def fmt_utc(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_to_utc(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def age_hours(now_epoch, mtime):
    val = round(max(0.0, float(now_epoch) - float(mtime)) / 3600.0, 1)
    return min(val, 1000000.0)


# --------------------------------------------------------------------------
# Command runner: fixed PATH, absolute binaries, argument whitelist, no shell
# --------------------------------------------------------------------------

class CommandResult(object):
    __slots__ = ("key", "rc", "ok", "out", "timed_out", "truncated")

    def __init__(self, key, rc, ok, out, timed_out, truncated=False):
        self.key = key
        self.rc = rc
        self.ok = ok
        self.out = out
        self.timed_out = timed_out
        self.truncated = truncated


class Runner(object):
    """Executes only allowlisted local binaries with fixed arguments and a
    hard timeout.  Never uses a shell and never passes user-controlled text."""

    def __init__(self, binaries=None):
        self.binaries = binaries or BINARIES
        self.calls = []

    def binary(self, key):
        for path in self.binaries.get(key, []):
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
        return None

    def has(self, key):
        return self.binary(key) is not None

    def run(self, key, args, timeout=10):
        if key not in ALLOWED_COMMANDS:
            raise ValueError("command not allowlisted: %r" % (key,))
        argv = []
        for a in args:
            if not isinstance(a, str):
                raise ValueError("argument must be str")
            argv.append(a)
        self.calls.append((key, list(argv)))
        binary = self.binary(key)
        if binary is None:
            return CommandResult(key, None, False, "", False)
        try:
            proc = subprocess.Popen(
                [binary] + argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd="/",
                env=dict(FIXED_ENV),
                close_fds=True,
            )
        except OSError:
            return CommandResult(key, None, False, "", False)
        timed_out = False
        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                proc.kill()
            except OSError:
                pass
            try:
                out, _ = proc.communicate(timeout=2)
            except Exception:
                out = b""
        rc = None if timed_out else proc.returncode
        raw = out or b""
        limit = JOURNAL_MAX_BYTES if key == "journalctl" else OUTPUT_MAX
        truncated = len(raw) > limit
        text = raw[:limit].decode("utf-8", "replace")
        return CommandResult(key, rc, True, text, timed_out, truncated)


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    cfg["cert_paths"] = []
    cfg["backup_paths"] = []
    try:
        with open(path, "r") as f:
            raw = json.load(f)
    except Exception:
        return cfg
    if not isinstance(raw, dict):
        return cfg
    services = raw.get("services")
    if isinstance(services, list):
        clean = []
        for u in services:
            if isinstance(u, str) and RE_UNIT.match(u):
                clean.append(u)
        cfg["services"] = clean[:MAX_SERVICES]
    for key, cap in (("cert_paths", MAX_CERT_PATHS), ("backup_paths", MAX_BACKUP_PATHS)):
        vals = raw.get(key)
        if isinstance(vals, list):
            clean = []
            for p in vals:
                if isinstance(p, str) and p.startswith("/") and "\x00" not in p and len(p) <= 512:
                    clean.append(p)
            cfg[key] = clean[:cap]
    for key in ("index_stale_hours", "repo_stale_hours"):
        val = raw.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and 1 <= val <= 8760:
            cfg[key] = float(val)
    # Explicit opt-in only; a string path or truthy value is not accepted.
    if raw.get("singbox_ledger") is True:
        cfg["singbox_ledger"] = True
    return cfg


# --------------------------------------------------------------------------
# fast: Docker + services
# --------------------------------------------------------------------------

def sanitize_image(value):
    """Map a Docker Config.Image to the wire imagePattern.

    Digest suffixes (@sha256:...) and registry ports (host:5000/...) are not
    accepted by internal/protocol/patrol.go, so they are normalized away
    rather than rejecting the whole fast section or dropping the container.
    The container keeps its observed state/health even when the reference
    cannot be represented; the label falls back to "unknown".
    """
    raw = (value or "").strip()
    if "://" in raw or any(ch.isspace() for ch in raw):
        return "unknown"
    if "@" in raw:
        # Only a digest suffix is normalized away; userinfo/credentials or
        # other '@' forms are never emitted.
        if not re.search(r"@sha256:[0-9a-fA-F]{64}$", raw):
            return "unknown"
        raw = raw.split("@", 1)[0]
    # Preserve tag case; registry host/path must be lowercase per Docker.
    slash = raw.rfind("/")
    colon = raw.rfind(":")
    tag = ""
    name = raw
    if colon > slash:
        tag = raw[colon + 1:]
        name = raw[:colon]
    name = name.lower()
    # Registry port (host:5000) is valid in the wire pattern; sanitize parts.
    parts = name.split("/", 1)
    host = parts[0]
    path = parts[1] if len(parts) > 1 else ""
    port_part = ""
    if ":" in host:
        h, _, port = host.partition(":")
        if not port.isdigit() or len(port) > 5:
            return "unknown"
        host = h
        port_part = ":" + port
    host = re.sub(r"[^a-z0-9._-]", "-", host).strip("-")
    if path:
        path = re.sub(r"[^a-z0-9._/-]", "-", path).strip("/")
        path = re.sub(r"/{2,}", "/", path)
    if not host or not re.match(r"^[a-z0-9]", host):
        host = "unknown"
    if len(host) > 190:
        host = host[:190]
    host = host + port_part
    if path and not re.match(r"^[a-z0-9]", path):
        path = ""
    if len(path) > 190:
        path = path[:190]
    out = host + ("/" + path if path else "")
    if tag:
        tag = re.sub(r"[^A-Za-z0-9._-]", "-", tag)[:128]
    if tag:
        out = out + ":" + tag
    if not RE_IMAGE.match(out):
        return "unknown"
    return out


def map_docker_state(value):
    s = (value or "").strip().lower()
    return s if s in DOCKER_STATES else "unknown"


def map_health(value):
    s = (value or "").strip().lower()
    if s in ("", "none"):
        return "none"
    if s in HEALTH_STATES:
        return s
    return "unknown"


def map_service_state(value):
    s = (value or "").strip().lower()
    return s if s in SERVICE_STATES else "unknown"


def read_cgroup_v2(cgroup_root, container_id, now_epoch, prev_state):
    """Return (memory_bytes, cpu_pct, new_state_entry) for one container.

    Missing files -> None (never zero).  cpu_pct needs a previous sample and
    is omitted on the first run, counter reset, or non-positive interval.
    """
    base = None
    candidates = [
        os.path.join(cgroup_root, "system.slice", "docker-%s.scope" % container_id),
        os.path.join(cgroup_root, "docker", container_id),
    ]
    for cand in candidates:
        if os.path.isdir(cand):
            base = cand
            break
    if base is None:
        return None, None, None

    mem = None
    try:
        with open(os.path.join(base, "memory.current"), "r") as f:
            val = int(f.read().strip())
        if 0 <= val <= (1 << 50):
            mem = val
    except Exception:
        mem = None

    usage = None
    try:
        with open(os.path.join(base, "cpu.stat"), "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "usage_usec":
                    usage = int(parts[1])
                    break
    except Exception:
        usage = None

    cpu_pct = None
    new_state = None
    if usage is not None and usage >= 0:
        new_state = {"usage_usec": usage, "at": now_epoch}
        prev = prev_state.get(container_id) if isinstance(prev_state, dict) else None
        if isinstance(prev, dict):
            pu = prev.get("usage_usec")
            pa = prev.get("at")
            if (isinstance(pu, int) and not isinstance(pu, bool)
                    and isinstance(pa, (int, float)) and not isinstance(pa, bool)
                    and now_epoch > pa):
                delta = usage - pu
                if delta >= 0:
                    cpu_pct = round((delta / 1000000.0) / (now_epoch - pa) * 100.0, 2)
                    if cpu_pct > 1e6:
                        cpu_pct = 1e6
    return mem, cpu_pct, new_state


def collect_docker(runner, now_epoch, cgroup_root, prev_state):
    """Return (docker_enum, containers_or_None, new_state)."""
    if not runner.has("docker"):
        return "absent", [], {}

    ps = runner.run("docker", ["ps", "-aq", "--no-trunc"], timeout=10)
    if not ps.ok or ps.rc != 0:
        return "unknown", None, {}
    ids = []
    for line in ps.out.splitlines():
        cid = line.strip()
        if re.match(r"^[0-9a-f]{12,64}$", cid):
            ids.append(cid)
    if not ids:
        return "ok", [], {}

    ids = ids[:MAX_CONTAINERS]
    expected = set(ids)
    inspect = runner.run("docker", ["inspect", "--type", "container",
                                    "--format", INSPECT_FMT] + ids, timeout=15)
    if not inspect.ok or inspect.timed_out:
        return "unknown", None, {}
    # Partial stdout with rc != 0 (e.g. a template error on one container) must
    # never be reported as a complete "ok" list: require rc == 0 and every
    # requested ID to be parsed exactly once.
    if inspect.rc != 0:
        return "unknown", None, {}

    containers = []
    new_state = {}
    seen_names = set()
    seen_ids = set()
    parse_error = False
    for line in inspect.out.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) < 7:
            parse_error = True
            continue
        cid = fields[0].strip()
        name = fields[1].strip().lstrip("/")
        image_raw = fields[2].strip()
        state = map_docker_state(fields[3])
        health = map_health(fields[4])
        restarts_raw = fields[5].strip()
        oom_raw = fields[6].strip().lower()
        if cid not in expected or cid in seen_ids:
            parse_error = True
            continue
        if not RE_CONTAINER.match(name) or name in seen_names:
            parse_error = True
            continue
        image = sanitize_image(image_raw)
        seen_ids.add(cid)
        seen_names.add(name)
        restarts = None
        try:
            rv = int(restarts_raw)
            if rv >= 0:
                restarts = rv
        except Exception:
            restarts = None
        oom = True if oom_raw == "true" else (False if oom_raw == "false" else None)

        entry = {
            "name": name,
            "image": image,
            "state": state,
            "health": health,
            "restarts": restarts,
            "oom": oom,
        }
        mem = None
        cpu_pct = None
        mem, cpu_pct, st = read_cgroup_v2(cgroup_root, cid, now_epoch, prev_state)
        if st is not None:
            new_state[cid] = st
        if mem is not None:
            entry["memory_bytes"] = mem
        if cpu_pct is not None:
            entry["cpu_pct"] = cpu_pct
        containers.append(entry)

    if parse_error or seen_ids != expected:
        return "unknown", None, {}
    containers.sort(key=lambda c: c["name"])
    containers = containers[:MAX_CONTAINERS]
    return "ok", containers, new_state


def collect_services(runner, services_cfg):
    if services_cfg is None:
        return None
    if not services_cfg:
        return []
    states = {}
    if runner.has("systemctl"):
        res = runner.run("systemctl", ["show", "-p", "Id", "-p", "ActiveState"] + list(services_cfg), timeout=10)
        if res.ok and res.rc == 0:
            cur_id = None
            for line in res.out.splitlines():
                if line.startswith("Id="):
                    cur_id = line[3:].strip()
                elif line.startswith("ActiveState=") and cur_id:
                    states[cur_id] = line[len("ActiveState="):].strip()
                    cur_id = None
    out = []
    for unit in services_cfg[:MAX_SERVICES]:
        out.append({"name": unit, "state": map_service_state(states.get(unit))})
    return out


def collect_failed_units(runner):
    if not runner.has("systemctl"):
        return None
    res = runner.run("systemctl", ["--failed", "--no-legend", "--no-pager"], timeout=10)
    if not res.ok or res.rc != 0:
        return None
    count = 0
    for line in res.out.splitlines():
        if line.strip():
            count += 1
    return count


def collect_fast(runner, config, now_dt, paths, prev_state):
    now_epoch = now_dt.timestamp()
    cgroup_root = paths.get("cgroup_root", DEFAULT_PATHS["cgroup_root"])
    docker_state, containers, new_state = collect_docker(
        runner, now_epoch, cgroup_root, prev_state)
    fast = {
        "observed_at": fmt_utc(now_dt),
        "docker": docker_state,
        "containers": containers,
        "services": collect_services(runner, config.get("services")),
        "failed_units": collect_failed_units(runner),
    }
    return fast, new_state


# --------------------------------------------------------------------------
# daily: packages, events, certs, backups, ssh/fail2ban/firewall
# --------------------------------------------------------------------------

def parse_valid_until(path):
    """Read Valid-Until from an InRelease/Release file.  Returns epoch or None."""
    try:
        with open(path, "rb") as f:
            data = f.read(512 * 1024)
        text = data.decode("utf-8", "replace")
    except Exception:
        return None
    m = re.search(r"^Valid-Until:\s*(.+?)\s*$", text, re.M)
    if not m:
        return None
    try:
        dt = parsedate_to_datetime(m.group(1))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def evaluate_index_file(path, now_epoch, stale_hours):
    """Return (age_hours, state) for one index file.

    A Valid-Until header wins; otherwise the conservative stale threshold
    applies (180 days by default).
    """
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return None, "unknown"
    except OSError:
        return None, "unknown"
    age = age_hours(now_epoch, st.st_mtime)
    valid_until = parse_valid_until(path)
    if valid_until is not None:
        state = "ok" if now_epoch <= valid_until else "stale"
    else:
        state = "ok" if age <= stale_hours else "stale"
    return age, state


def uri_to_list_prefix(uri):
    """Map an apt source URI to the prefix apt uses in /var/lib/apt/lists.

    http://deb.debian.org/debian/ -> deb.debian.org_debian
    """
    s = (uri or "").strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    elif s.startswith("file:"):
        s = s[5:].lstrip("/")
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    s = s.rstrip("/")
    return s.replace("/", "_")


def find_index_file(list_names, lists_dir, uri, suite):
    """Locate the InRelease/Release belonging to exactly this source + suite."""
    prefix = uri_to_list_prefix(uri)
    if not prefix:
        return None
    # APT encodes the literal suite "*" (e.g. SagerNet) as %2a, not a glob.
    if suite == "*":
        for encoded in ("%2a", "%2A", "*"):
            for suffix in ("_InRelease", "_Release"):
                name = prefix + "_dists_" + encoded + suffix
                if name in list_names and os.path.isfile(os.path.join(lists_dir, name)):
                    return os.path.join(lists_dir, name)
        return None
    stem = prefix + "_dists_" + suite
    names = []
    for suffix in ("_InRelease", "_Release"):
        exact = stem + suffix
        if exact in list_names:
            names.append(exact)
    if not names:
        for n in list_names:
            if n.startswith(stem + "_") and (n.endswith("_InRelease") or n.endswith("_Release")):
                names.append(n)
    best = None
    for n in names:
        p = os.path.join(lists_dir, n)
        try:
            st = os.stat(p)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and (best is None or st.st_mtime > best[0]):
            best = (st.st_mtime, p)
    return best[1] if best else None


def parse_apt_upgradable(text):
    items = []
    seen = set()
    for line in text.splitlines():
        m = re.match(r"^(\S+)/(\S+)\s+(\S+)\s+(\S+)", line)
        if not m:
            continue
        name = m.group(1).split(":")[0]
        version = m.group(3)
        if not RE_PKG.match(name) or not RE_VERSION.match(version):
            continue
        if name in seen:
            continue
        seen.add(name)
        items.append({"name": name, "version": version})
    items.sort(key=lambda x: x["name"])
    return items


def parse_dpkg_events(path, now_epoch):
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return []
        with open(path, "rb") as f:
            size = st.st_size
            if size > 512 * 1024:
                f.seek(size - 512 * 1024)
            data = f.read()
        text = data.decode("utf-8", "replace")
    except Exception:
        return []
    events = []
    for line in text.splitlines():
        m = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (install|upgrade|remove) (\S+) (\S+)(?: (\S+))?", line)
        if not m:
            continue
        ts, action, pkg_raw, tok4, tok5 = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        name = pkg_raw.split(":")[0]
        if action == "remove":
            primary, secondary = tok4, tok5
        else:
            primary, secondary = tok5, tok4
        if primary == "<none>":
            primary = secondary
        if not RE_PKG.match(name) or not primary or not RE_VERSION.match(primary):
            continue
        version = primary
        try:
            epoch = time.mktime(time.strptime(ts, "%Y-%m-%d %H:%M:%S"))
        except Exception:
            continue
        if epoch > now_epoch + 86400:
            continue
        events.append((epoch, {"at": epoch_to_utc(epoch), "action": action,
                               "name": name, "version": version}))
    events.sort(key=lambda x: x[0], reverse=True)
    return [e[1] for e in events]


def apt_events(paths, now_epoch):
    log = paths.get("dpkg_log")
    files = []
    if log and os.path.isfile(log):
        files.append(log)
    if log and os.path.isfile(log + ".1"):
        files.append(log + ".1")
    if not files:
        return None
    merged = []
    for f in files:
        merged.extend(parse_dpkg_events(f, now_epoch))
    # newest first
    def sort_key(ev):
        try:
            return calendar.timegm(time.strptime(ev["at"], "%Y-%m-%dT%H:%M:%SZ"))
        except Exception:
            return 0
    merged.sort(key=sort_key, reverse=True)
    return merged[:MAX_EVENTS]


def sanitize_alias(stem):
    # repoPattern in internal/protocol/patrol.go: no colon, no URL punctuation.
    alias = stem.strip().lower()
    alias = re.sub(r"[^a-z0-9._-]+", "-", alias)
    alias = alias.strip("-")
    if len(alias) > 63:
        alias = alias[:63]
    if alias and RE_REPO.match(alias):
        return alias
    return None


def _valid_suite(value):
    return value == "*" or bool(re.match(r"^[A-Za-z0-9._-]{1,64}$", value or ""))


def apt_source_entries(paths):
    """Parse enabled apt sources.

    Returns None when no source files are readable, else a list of
    {"alias", "uri", "suites"} entries (one per URI/source stanza).  Aliases
    are sanitized file stems, suffixed when one file defines several sources.
    """
    sources_list = paths.get("apt_sources")
    sdir = paths.get("apt_sources_d")
    files = []
    if sources_list and os.path.isfile(sources_list):
        files.append((sources_list, "sources"))
    if sdir and os.path.isdir(sdir):
        try:
            names = sorted(os.listdir(sdir))
        except OSError:
            names = []
        for n in names:
            if n.endswith(".list") or n.endswith(".sources"):
                files.append((os.path.join(sdir, n), n.rsplit(".", 1)[0]))
    if not files:
        return None
    raw_entries = []
    for fpath, stem in files:
        try:
            with open(fpath, "rb") as f:
                text = f.read(256 * 1024).decode("utf-8", "replace")
        except Exception:
            continue
        if fpath.endswith(".sources"):
            stanzas = re.split(r"\n\s*\n", text)
            for stanza in stanzas:
                if re.search(r"^Enabled:[ \t]*(no|false|0)[ \t]*\r?$", stanza, re.I | re.M):
                    continue
                uris = []
                suites = []
                types = []
                for line in stanza.splitlines():
                    m = re.match(r"^([A-Za-z-]+):\s*(.*)$", line)
                    if not m:
                        continue
                    key = m.group(1).lower()
                    val = m.group(2).strip()
                    if key == "uris":
                        uris.extend(val.split())
                    elif key == "suites":
                        suites.extend(val.split())
                    elif key == "types":
                        types.extend(val.split())
                if types and "deb" not in types and "deb-src" not in types:
                    continue
                clean_suites = []
                for s in suites:
                    if _valid_suite(s) and s not in clean_suites:
                        clean_suites.append(s)
                for uri in uris:
                    raw_entries.append((stem, uri, clean_suites))
        else:
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) < 3 or parts[0] not in ("deb", "deb-src"):
                    continue
                idx = 1
                if parts[idx].startswith("["):
                    while idx < len(parts) and not parts[idx].endswith("]"):
                        idx += 1
                    idx += 1
                if idx + 1 >= len(parts):
                    continue
                uri = parts[idx]
                suite = parts[idx + 1]
                if _valid_suite(suite):
                    raw_entries.append((stem, uri, [suite]))
    # Merge deb and deb-src lines that share one source file and URI; they
    # read the same InRelease index and must not appear as duplicate repos.
    merged = []
    index = {}
    for stem, uri, suites in raw_entries:
        key = (stem, uri)
        if key in index:
            existing = merged[index[key]]
            for s in suites:
                if s not in existing["suites"]:
                    existing["suites"].append(s)
            continue
        entry = {"stem": stem, "uri": uri, "suites": list(suites)}
        index[key] = len(merged)
        merged.append(entry)
    entries = []
    used = {}
    for item in merged:
        base = sanitize_alias(item["stem"])
        if not base:
            continue
        used[base] = used.get(base, 0) + 1
        alias = base if used[base] == 1 else sanitize_alias("%s-%d" % (base, used[base]))
        if not alias:
            continue
        entries.append({"alias": alias, "uri": item["uri"], "suites": item["suites"]})
    return entries


def collect_apt_state(paths, now_epoch, stale_hours):
    """Return (index_age_hours, index_state, repositories_or_None).

    Each enabled source is matched to its own InRelease/Release using the URI
    prefix and suite; another source's fresher index can never make a missing
    or expired source look ok.  Overall state: stale if any enabled repo is
    stale, unknown if any is missing/unreadable (or none configured), ok only
    when every enabled repo is ok.  index_age_hours is the oldest enabled
    index age (null if none was found).
    """
    entries = apt_source_entries(paths)
    if entries is None:
        return None, "unknown", None
    if not entries:
        return None, "unknown", []
    lists_dir = paths.get("apt_lists")
    list_names = []
    if lists_dir and os.path.isdir(lists_dir):
        try:
            list_names = os.listdir(lists_dir)
        except OSError:
            list_names = []
    repos = []
    for e in entries:
        ages = []
        states = []
        for suite in e["suites"]:
            path = find_index_file(list_names, lists_dir, e["uri"], suite)
            if path is None:
                states.append("unknown")
                continue
            age, st = evaluate_index_file(path, now_epoch, stale_hours)
            if age is not None:
                ages.append(age)
            states.append(st)
        if not states:
            rstate = "unknown"
        elif "stale" in states:
            rstate = "stale"
        elif "unknown" in states:
            rstate = "unknown"
        else:
            rstate = "ok"
        repos.append({"name": e["alias"], "state": rstate,
                      "age_hours": max(ages) if ages else None})
        if len(repos) >= MAX_REPOS:
            break
    all_ages = [r["age_hours"] for r in repos if r["age_hours"] is not None]
    age = max(all_ages) if all_ages else None
    states = [r["state"] for r in repos]
    if "stale" in states:
        state = "stale"
    elif "unknown" in states:
        state = "unknown"
    else:
        state = "ok"
    return age, state, repos


def apt_reboot_required(paths):
    for p in paths.get("reboot_required", []):
        if os.path.exists(p):
            return True
    return False


# --- yum / dnf -------------------------------------------------------------

def find_newest_mtime(root, max_depth=3, filename=None):
    newest = None
    if not root or not os.path.isdir(root):
        return None
    base_depth = root.rstrip("/").count("/")
    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath.rstrip("/").count("/") - base_depth
        if depth >= max_depth:
            dirnames[:] = []
        if filename is not None:
            for fn in filenames:
                if fn == filename:
                    try:
                        m = os.stat(os.path.join(dirpath, fn)).st_mtime
                        if newest is None or m > newest:
                            newest = m
                    except OSError:
                        pass
        else:
            try:
                m = os.stat(dirpath).st_mtime
                if newest is None or m > newest:
                    newest = m
            except OSError:
                pass
    return newest


def yum_index_info(paths, now_epoch, stale_hours):
    cache = paths.get("dnf_cache")
    m = find_newest_mtime(cache, max_depth=3, filename="repomd.xml")
    if m is None:
        cache = paths.get("yum_cache")
        m = find_newest_mtime(cache, max_depth=3, filename="repomd.xml")
    if m is None:
        # Fall back to directory mtimes (yum 3 layout).
        for c in (paths.get("yum_cache"), paths.get("dnf_cache")):
            mm = find_newest_mtime(c, max_depth=2)
            if mm is not None and (m is None or mm > m):
                m = mm
    if m is None:
        return None, "unknown"
    age = age_hours(now_epoch, m)
    return age, ("ok" if age <= stale_hours else "stale")


ARCH_SUFFIX = re.compile(r"\.(x86_64|noarch|aarch64|i686|ppc64le|s390x|armv7hl|armhfp)$")


def parse_dnf_upgradable(text):
    items = []
    seen = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(("Last metadata", "Security:", "Obsoleting", "Loaded plugins", "Updating", "Metadata")):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        namearch, version = parts[0], parts[1]
        if namearch.endswith("."):
            continue
        name = ARCH_SUFFIX.sub("", namearch)
        if not RE_PKG.match(name) or not RE_VERSION.match(version):
            continue
        if name in seen:
            continue
        seen.add(name)
        items.append({"name": name, "version": version})
    items.sort(key=lambda x: x["name"])
    return items


def parse_nevra(token):
    token = token.strip()
    if not token:
        return None, None
    base = ARCH_SUFFIX.sub("", token)
    parts = base.rsplit("-", 2)
    if len(parts) == 3:
        name, ver, rel = parts
        version = "%s-%s" % (ver, rel)
    elif len(parts) == 2:
        name, version = parts
    else:
        return None, None
    if not RE_PKG.match(name) or not RE_VERSION.match(version):
        return None, None
    return name, version


def parse_dnf_log_events(path, now_epoch):
    events = []
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return events
        with open(path, "rb") as f:
            if st.st_size > 512 * 1024:
                f.seek(st.st_size - 512 * 1024)
            text = f.read().decode("utf-8", "replace")
    except Exception:
        return events
    action_map = {"Installed": "install", "Upgraded": "upgrade",
                  "Removed": "remove", "Reinstalled": "install"}
    for line in text.splitlines():
        m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:([+-])(\d{2}):?(\d{2}))?\s+.*?\b(Installed|Upgraded|Removed|Reinstalled):\s+(.+)$", line)
        if not m:
            continue
        base = m.group(1)
        sign, hh, mm = m.group(2), m.group(3), m.group(4)
        action = action_map[m.group(5)]
        rest = m.group(6).strip()
        if "->" in rest:
            rest = rest.split("->")[-1].strip()
        token = rest.split()[0] if rest.split() else ""
        name, version = parse_nevra(token)
        if not name:
            continue
        try:
            epoch = calendar.timegm(time.strptime(base, "%Y-%m-%dT%H:%M:%S"))
            if sign:
                offset = int(hh) * 3600 + int(mm) * 60
                epoch = epoch - offset if sign == "+" else epoch + offset
        except Exception:
            continue
        if epoch > now_epoch + 86400:
            continue
        events.append((epoch, {"at": epoch_to_utc(epoch), "action": action,
                               "name": name, "version": version}))
    return events


def parse_yum_log_events(path, now_epoch):
    events = []
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return events
        with open(path, "rb") as f:
            if st.st_size > 512 * 1024:
                f.seek(st.st_size - 512 * 1024)
            text = f.read().decode("utf-8", "replace")
    except Exception:
        return events
    action_map = {"Installed": "install", "Updated": "upgrade",
                  "Upgraded": "upgrade", "Erased": "remove", "Removed": "remove"}
    cur_year = time.gmtime(now_epoch).tm_year
    for line in text.splitlines():
        m = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(Installed|Updated|Upgraded|Erased|Removed):\s+(\S+)", line)
        if not m:
            continue
        ts = "%d %s" % (cur_year, " ".join(m.group(1).split()))
        action = action_map[m.group(2)]
        name, version = parse_nevra(m.group(3))
        if not name:
            continue
        try:
            epoch = time.mktime(time.strptime(ts, "%Y %b %d %H:%M:%S"))
            if epoch > now_epoch + 86400:
                epoch = time.mktime(time.strptime("%d %s" % (cur_year - 1, " ".join(m.group(1).split())), "%Y %b %d %H:%M:%S"))
        except Exception:
            continue
        if epoch > now_epoch + 86400:
            continue
        events.append((epoch, {"at": epoch_to_utc(epoch), "action": action,
                               "name": name, "version": version}))
    return events


def yum_events(paths, now_epoch):
    files = []
    for key in ("dnf_log", "yum_log"):
        p = paths.get(key)
        if p and os.path.isfile(p):
            files.append((key, p))
    if not files:
        return None
    merged = []
    for key, p in files:
        if key == "dnf_log":
            merged.extend(parse_dnf_log_events(p, now_epoch))
        else:
            merged.extend(parse_yum_log_events(p, now_epoch))
    merged.sort(key=lambda x: x[0], reverse=True)
    return [e[1] for e in merged[:MAX_EVENTS]]


def _repo_cache_mtime(paths, raw_id):
    """Newest repomd.xml (or dir mtime) for one configured yum/dnf repo id."""
    best = None
    for cache_root in (paths.get("dnf_cache"), paths.get("yum_cache")):
        if not cache_root or not os.path.isdir(cache_root):
            continue
        try:
            entries = os.listdir(cache_root)
        except OSError:
            continue
        for name in entries:
            # DNF appends a hash. Do not borrow e.g. epel-modular for epel.
            if name == raw_id or re.fullmatch(re.escape(raw_id) + r"-[0-9a-fA-F]{16}", name):
                base = os.path.join(cache_root, name)
                m = find_newest_mtime(base, max_depth=3, filename="repomd.xml")
                if m is None:
                    try:
                        m = os.stat(base).st_mtime
                    except OSError:
                        m = None
                if m is not None and (best is None or m > best):
                    best = m
    return best


def yum_repositories(paths, now_epoch, stale_hours):
    repo_dir = paths.get("yum_repos")
    if not repo_dir or not os.path.isdir(repo_dir):
        return None
    try:
        names = sorted(os.listdir(repo_dir))
    except OSError:
        return None
    repo_files = [n for n in names if n.endswith(".repo")]
    if not repo_files:
        return None
    repos = []
    seen = set()
    for n in repo_files:
        try:
            with open(os.path.join(repo_dir, n), "rb") as f:
                text = f.read(256 * 1024).decode("utf-8", "replace")
        except Exception:
            continue
        for section in re.split(r"(?m)^[ \t]*\[", text)[1:]:
            m = re.match(r"^([^\]\r\n]+)\]", section)
            if not m:
                continue
            if re.search(r"(?im)^[ \t]*enabled[ \t]*=[ \t]*(0|no|false|off)\b", section):
                continue
            raw_id = m.group(1).strip()
            alias = sanitize_alias(raw_id)
            if not alias or alias in seen:
                continue
            seen.add(alias)
            best = _repo_cache_mtime(paths, raw_id)
            if best is None:
                repos.append({"name": alias, "state": "unknown", "age_hours": None})
            else:
                age = age_hours(now_epoch, best)
                repos.append({"name": alias,
                              "state": "ok" if age <= stale_hours else "stale",
                              "age_hours": age})
            if len(repos) >= MAX_REPOS:
                break
        if len(repos) >= MAX_REPOS:
            break
    return repos


def collect_yum_state(paths, now_epoch, stale_hours):
    """Return (index_age_hours, index_state, repositories_or_None).

    When repo files are configured, each repo's own cache age decides its
    state and the overall state never borrows another repo's fresher cache.
    """
    repos = yum_repositories(paths, now_epoch, stale_hours)
    if repos is None:
        age, state = yum_index_info(paths, now_epoch, stale_hours)
        return age, state, None
    if not repos:
        return None, "unknown", []
    ages = [r["age_hours"] for r in repos if r["age_hours"] is not None]
    age = max(ages) if ages else None
    states = [r["state"] for r in repos]
    if "stale" in states:
        state = "stale"
    elif "unknown" in states:
        state = "unknown"
    else:
        state = "ok"
    return age, state, repos


# --- certificates / backups / security -------------------------------------

def parse_not_after(value):
    try:
        dt = datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
        return dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def cert_expiry_days(runner, path, now_dt):
    decoder = None
    ssl_mod = getattr(ssl, "_ssl", None)
    if ssl_mod is not None:
        decoder = getattr(ssl_mod, "_test_decode_cert", None)
    if decoder is not None:
        try:
            info = decoder(path)
            na = info.get("notAfter") if isinstance(info, dict) else None
            exp = parse_not_after(na) if na else None
            if exp is not None:
                return int(math.floor((exp - now_dt).total_seconds() / 86400.0))
        except Exception:
            pass
    if runner.has("openssl"):
        res = runner.run("openssl", ["x509", "-enddate", "-noout", "-in", path], timeout=5)
        if res.ok and res.rc == 0:
            m = re.search(r"notAfter=(.+)", res.out)
            if m:
                exp = parse_not_after(m.group(1))
                if exp is not None:
                    return int(math.floor((exp - now_dt).total_seconds() / 86400.0))
    return None


def collect_cert_days(runner, config, now_dt):
    # The wire contract bounds cert_days to [-1e6, 1e6]; negative values are
    # kept so an already-expired certificate is visible, not hidden as zero.
    days = []
    for path in config.get("cert_paths", []):
        d = cert_expiry_days(runner, path, now_dt)
        if d is not None:
            days.append(max(-1000000, min(d, 1000000)))
    if not days:
        return None
    return min(days)


def collect_backup_age(config, now_epoch):
    newest = None
    for pat in config.get("backup_paths", []):
        try:
            if any(ch in pat for ch in "*?["):
                matches = glob.glob(pat)
            else:
                matches = [pat]
            for m in matches:
                try:
                    st = os.stat(m)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    newest = st.st_mtime if newest is None else max(newest, st.st_mtime)
                elif stat.S_ISDIR(st.st_mode):
                    try:
                        entries = os.listdir(m)
                    except OSError:
                        continue
                    for name in entries:
                        try:
                            st2 = os.stat(os.path.join(m, name))
                            if stat.S_ISREG(st2.st_mode):
                                newest = st2.st_mtime if newest is None else max(newest, st2.st_mtime)
                        except OSError:
                            continue
        except Exception:
            continue
    if newest is None:
        return None
    val = round(max(0.0, float(now_epoch) - newest) / 3600.0, 1)
    return min(val, 1000000.0)


def collect_ssh_failed(runner):
    """Count SSH failures without double-counting invalid-user pairs.

    Only lines beginning with "Invalid user" and lines beginning with
    "Failed password" that are not "for invalid user" count.  Empty journal
    output is not reliable evidence of zero failures, so it yields null.
    """
    if not runner.has("journalctl"):
        return None
    res = runner.run("journalctl", ["--no-pager", "-q", "--since", "24 hours ago",
                                    "-o", "cat", SSH_EVENTS, "-n", str(JOURNAL_MAX_LINES),
                                    "-u", "ssh", "-u", "sshd"], timeout=15)
    if not res.ok or res.timed_out or res.rc != 0 or res.truncated:
        return None
    lines = res.out.splitlines()
    if not res.out.strip() or len(lines) >= JOURNAL_MAX_LINES:
        return None
    count = 0
    for line in lines:
        s = line.lstrip()
        if s.startswith("Invalid user"):
            count += 1
        elif s.startswith("Failed password") and " for invalid user" not in s:
            count += 1
    return count


def collect_banned(runner):
    if not runner.has("fail2ban-client"):
        return None
    res = runner.run("fail2ban-client", ["status", "sshd"], timeout=5)
    if not res.ok or res.timed_out or res.rc != 0:
        return None
    m = re.search(r"Currently banned:\s*(\d+)", res.out)
    if not m:
        return None
    return int(m.group(1))


def _systemd_service_state(runner, unit):
    """Return active|inactive|failed|activating|deactivating|reloading|
    absent|unknown for a unit using systemctl show (read-only, no shell)."""
    if not runner.has("systemctl"):
        return "unknown"
    res = runner.run("systemctl", [
        "show", "--no-pager", "--property=LoadState",
        "--property=ActiveState", unit], timeout=5)
    if not res.ok or res.timed_out or res.rc != 0:
        return "unknown"
    load = None
    active = None
    for line in res.out.splitlines():
        if line.startswith("LoadState="):
            load = line.split("=", 1)[1].strip()
        elif line.startswith("ActiveState="):
            active = line.split("=", 1)[1].strip()
    if load == "not-found":
        return "absent"
    if active in ("active", "inactive", "failed", "activating",
                  "deactivating", "reloading"):
        return active
    return "unknown"


def _read_ufw_enabled(paths):
    """Read /etc/ufw/ufw.conf ENABLED=yes|no.  Returns True/False/None."""
    conf = paths.get("ufw_conf", DEFAULT_PATHS["ufw_conf"])
    try:
        with open(conf, "rb") as f:
            text = f.read(64 * 1024).decode("utf-8", "replace")
    except Exception:
        return None
    for line in text.splitlines():
        m = re.match(r"^\s*ENABLED\s*=\s*[\"']?([A-Za-z]+)", line)
        if m:
            val = m.group(1).lower()
            if val == "yes":
                return True
            if val == "no":
                return False
    return None


def collect_firewall(runner, paths=None):
    """Daily firewall status.

    Command evidence is tried first.  Under restricted permissions where the
    commands are unavailable/fail, fall back to the UFW config ENABLED flag
    plus systemd service state (service-level annotation, not a verified
    kernel ruleset check).
    """
    paths = paths or DEFAULT_PATHS
    if runner.has("ufw"):
        res = runner.run("ufw", ["status"], timeout=5)
        if res.ok and not res.timed_out:
            if re.search(r"^Status:\s*active\b", res.out, re.M):
                return "active"
            if re.search(r"^Status:\s*inactive\b", res.out, re.M):
                return "inactive"
    if runner.has("firewall-cmd"):
        res = runner.run("firewall-cmd", ["--state"], timeout=5)
        if res.ok and not res.timed_out:
            s = res.out.strip().lower()
            if s == "running":
                return "active"
            if "not running" in s:
                return "inactive"
    # Restricted-permission fallback: UFW config + systemd activity.
    ufw_enabled = _read_ufw_enabled(paths)
    ufw_state = _systemd_service_state(runner, "ufw.service")
    fw_state = _systemd_service_state(runner, "firewalld.service")
    if ufw_state == "active" or fw_state == "active":
        return "active"
    if ufw_enabled is False:
        return "inactive"
    if ufw_enabled is True and ufw_state == "inactive":
        return "unknown"
    if ufw_state in ("inactive", "failed") or fw_state in ("inactive", "failed"):
        return "inactive"
    return "unknown"


def collect_security_firewall(runner):
    """Service-status evidence only (not verified kernel rules)."""
    ufw_state = _systemd_service_state(runner, "ufw.service")
    fw_state = _systemd_service_state(runner, "firewalld.service")
    if ufw_state == "active":
        return "active", "ufw-service"
    if fw_state == "active":
        return "active", "firewalld-service"
    if ufw_state in ("inactive", "failed"):
        return "inactive", "ufw-service"
    if fw_state in ("inactive", "failed"):
        return "inactive", "firewalld-service"
    return "unknown", "unknown"


def detect_manager(runner, paths):
    if os.path.isfile(paths.get("dpkg_status", DEFAULT_PATHS["dpkg_status"])) and (
            runner.has("apt") or os.path.isdir(paths.get("apt_lists", DEFAULT_PATHS["apt_lists"]))):
        return "apt"
    if (runner.has("dnf") or runner.has("yum")
            or os.path.isdir(paths.get("dnf_cache", DEFAULT_PATHS["dnf_cache"]))
            or os.path.isdir(paths.get("yum_cache", DEFAULT_PATHS["yum_cache"]))):
        return "yum"
    return "unknown"


def collect_yum_pending(runner):
    for key in ("dnf", "yum"):
        if not runner.has(key):
            continue
        res = runner.run(key, ["-C", "-q", "check-update"], timeout=25)
        if not res.ok or res.timed_out:
            continue
        if res.rc == 0:
            return 0, []
        if res.rc == 100:
            items = parse_dnf_upgradable(res.out)
            return len(items), items[:MAX_UPDATES]
        return None, None
    return None, None


def collect_yum_reboot_required(runner):
    if not runner.has("needs-restarting"):
        return None
    res = runner.run("needs-restarting", ["-r"], timeout=10)
    if not res.ok or res.timed_out:
        return None
    if res.rc == 0:
        return False
    if res.rc == 1:
        return True
    return None


def collect_daily(runner, config, now_dt, paths):
    now_epoch = now_dt.timestamp()
    manager = detect_manager(runner, paths)
    daily = {
        "observed_at": fmt_utc(now_dt),
        "manager": manager,
        "index_state": "unknown",
        "index_age_hours": None,
        "pending": None,
        "updates": None,
        "events": None,
        "cert_days": None,
        "last_backup_age_hours": None,
        "ssh_failed": None,
        "banned": None,
        "firewall": None,
        "reboot_required": None,
        "repositories": None,
    }

    if manager == "apt":
        stale_hours = config.get("repo_stale_hours", DEFAULT_STALE_HOURS)
        idx_age, idx_state, repos = collect_apt_state(paths, now_epoch, stale_hours)
        daily["index_age_hours"] = idx_age
        daily["index_state"] = idx_state
        if runner.has("apt"):
            res = runner.run("apt", ["list", "--upgradable"], timeout=20)
            if res.ok and not res.timed_out and res.rc == 0:
                items = parse_apt_upgradable(res.out)
                daily["pending"] = len(items)
                daily["updates"] = items[:MAX_UPDATES]
        daily["events"] = apt_events(paths, now_epoch)
        daily["reboot_required"] = apt_reboot_required(paths)
        daily["repositories"] = repos
    elif manager == "yum":
        stale_hours = config.get("repo_stale_hours", DEFAULT_STALE_HOURS)
        idx_age, idx_state, repos = collect_yum_state(paths, now_epoch, stale_hours)
        daily["index_age_hours"] = idx_age
        daily["index_state"] = idx_state
        pending, updates = collect_yum_pending(runner)
        daily["pending"] = pending
        daily["updates"] = updates
        daily["events"] = yum_events(paths, now_epoch)
        daily["reboot_required"] = collect_yum_reboot_required(runner)
        daily["repositories"] = repos

    daily["cert_days"] = collect_cert_days(runner, config, now_dt)
    daily["last_backup_age_hours"] = collect_backup_age(config, now_epoch)
    daily["ssh_failed"] = collect_ssh_failed(runner)
    daily["banned"] = collect_banned(runner)
    daily["firewall"] = collect_firewall(runner, paths)
    return daily


# --------------------------------------------------------------------------
# security: banned-IP coverage + SSH counters + firewall service evidence
# --------------------------------------------------------------------------

SSH_SECURITY_FIELDS = ("failed_1h", "failed_24h", "invalid_24h",
                       "password_failed_24h", "accepted_24h",
                       "unique_sources_24h")


def parse_ip_literal(token, allow_cidr_host=False):
    """Return canonical IPv4/IPv6 literal or None.

    Rejects CIDR (except /32 and /128 when allow_cidr_host), zone ids,
    whitespace, brackets and anything that is not a plain literal.
    """
    if not isinstance(token, str):
        return None
    s = token.strip()
    if not s or s != token or any(ch.isspace() for ch in s):
        return None
    if "%" in s or "[" in s or "]" in s:
        return None
    if "/" in s:
        if not allow_cidr_host:
            return None
        addr, _, prefix = s.partition("/")
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return None
        if ip.version == 4 and prefix == "32":
            return str(ip)
        if ip.version == 6 and prefix == "128":
            return str(ip)
        return None
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    return str(ip)


def _source_unknown(name):
    return {"name": name, "status": "unknown", "count": None, "ips": []}


def _build_source(name, tokens, malformed=False):
    """Build a source entry from raw IP tokens.

    tokens may contain duplicates and invalid entries.  Invalid entries make
    the source partial (never silently complete); >512 unique IPs also make
    it partial while count keeps the accurate total.
    """
    valid = set()
    had_invalid = bool(malformed)
    for tok in tokens:
        ip = parse_ip_literal(tok)
        if ip is None:
            had_invalid = True
        else:
            valid.add(ip)
    ordered = sorted(valid)
    total = len(ordered)
    ips = ordered[:MAX_SOURCE_IPS]
    if had_invalid or total > MAX_SOURCE_IPS:
        status = "partial"
    else:
        status = "complete"
    return {"name": name, "status": status, "count": total, "ips": ips}


def collect_ssh_security(runner, now_epoch):
    """Count SSH failures/accepts from one bounded journalctl read.

    Uses short-unix structured timestamps.  Any timeout, non-zero exit,
    byte/line truncation, empty output or malformed line makes the counts
    unprovable and returns all-null fields.  Only counts and unique-source
    counts leave this function; usernames/raw lines are never emitted.
    """
    nulls = dict((k, None) for k in SSH_SECURITY_FIELDS)
    if not runner.has("journalctl"):
        return nulls
    since = int(now_epoch - 86400)
    until = int(now_epoch)
    res = runner.run("journalctl", [
        "--no-pager", "-q", "-o", "short-unix", SSH_EVENTS,
        "--since", "@%d" % since,
        "--until", "@%d" % until,
        "-n", str(JOURNAL_MAX_LINES),
        "-u", "ssh", "-u", "sshd",
    ], timeout=15)
    if (not res.ok or res.timed_out or res.rc != 0
            or getattr(res, "truncated", False)):
        return nulls
    text = res.out or ""
    if not text.strip():
        return nulls
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) >= JOURNAL_MAX_LINES:
        return nulls

    failed_1h = 0
    failed_24h = 0
    invalid_24h = 0
    password_failed_24h = 0
    accepted_24h = 0
    sources = set()
    sources_complete = True
    one_hour_ago = now_epoch - 3600

    for line in lines:
        m = re.match(r"^\s*(\d+(?:\.\d+)?)\s+\S+\s+\S+:\s?(.*)$", line)
        if not m:
            return nulls
        try:
            ts = float(m.group(1))
        except ValueError:
            return nulls
        msg = m.group(2)
        if ts < now_epoch - 86400 - 1 or ts > now_epoch + 1:
            continue
        invalid = msg.startswith("Invalid user")
        password_failed = (msg.startswith("Failed password")
                           and " for invalid user" not in msg)
        if invalid or password_failed:
            failed_24h += 1
            if ts >= one_hour_ago:
                failed_1h += 1
            if invalid:
                invalid_24h += 1
            else:
                password_failed_24h += 1
            ip = None
            for tok in re.findall(r"\bfrom\s+(\S+)", msg):
                cand = parse_ip_literal(tok)
                if cand is not None:
                    ip = cand
            if ip is None:
                sources_complete = False
            else:
                sources.add(ip)
        if msg.startswith("Accepted "):
            accepted_24h += 1

    return {
        "failed_1h": failed_1h,
        "failed_24h": failed_24h,
        "invalid_24h": invalid_24h,
        "password_failed_24h": password_failed_24h,
        "accepted_24h": accepted_24h,
        "unique_sources_24h": len(sources) if sources_complete else None,
    }


def collect_fail2ban_sources(runner):
    """Collect every fail2ban jail's banned IP list.

    Absent binary -> no sources (not a gap).  Present but unreadable status ->
    fail2ban:unknown unknown source so the gap is visible.
    """
    if not runner.has("fail2ban-client"):
        return []
    res = runner.run("fail2ban-client", ["status"], timeout=5)
    if (not res.ok or res.timed_out or res.rc != 0
            or getattr(res, "truncated", False)):
        return [_source_unknown("fail2ban:unknown")]
    m = re.search(r"Jail list:\s*(.*)", res.out)
    if not m:
        return [_source_unknown("fail2ban:unknown")]
    jails = []
    for part in m.group(1).split(","):
        name = part.strip()
        if name and name not in jails:
            jails.append(name)

    sources = []
    bad_name = False
    truncated_jails = False
    for jail in jails:
        if not RE_JAIL.match(jail):
            bad_name = True
            continue
        if len(sources) >= MAX_SECURITY_SOURCES - 1:
            truncated_jails = True
            break
        sres = runner.run("fail2ban-client", ["status", jail], timeout=5)
        if (not sres.ok or sres.timed_out or sres.rc != 0
                or getattr(sres, "truncated", False)):
            sources.append(_source_unknown("fail2ban:%s" % jail))
            continue
        cm = re.search(r"Currently banned:\s*(\d+)", sres.out)
        if not cm:
            sources.append(_source_unknown("fail2ban:%s" % jail))
            continue
        currently_banned = int(cm.group(1))
        bm = re.search(r"Banned IP list:\s*(.*)", sres.out)
        if not bm:
            if currently_banned == 0:
                tokens = []
            else:
                sources.append(_source_unknown("fail2ban:%s" % jail))
                continue
        else:
            tokens = bm.group(1).split()
        src = _build_source("fail2ban:%s" % jail, tokens)
        # The action's own counter must match the deduplicated parsed list;
        # any mismatch (duplicates, invalid tokens, truncation) is never
        # reported as complete.
        if src["count"] != currently_banned:
            if src["status"] == "complete":
                src["status"] = "partial"
        sources.append(src)
    if truncated_jails:
        sources.append({"name": "fail2ban:truncated", "status": "partial",
                        "count": None, "ips": []})
    elif bad_name:
        if not any(s["name"] == "fail2ban:unknown" for s in sources):
            sources.append(_source_unknown("fail2ban:unknown"))
    return sources


def _parse_ufw_rule_line(line):
    """Return banned IP for a whole-host inbound UFW deny line, else None.

    Only active iptables-restore lines on the user-input chain with exactly
    `-s <single IP>[/32|/128]` and `-j DROP|REJECT` (optional --reject-with)
    qualify.  Allow, port/proto/interface/destination/CIDR/any rules and any
    extra match options are ignored.
    """
    if not line or line.lstrip().startswith("#"):
        return None
    toks = line.split()
    if len(toks) < 6 or toks[0] != "-A":
        return None
    chain = toks[1]
    if chain not in ("ufw-user-input", "ufw6-user-input"):
        return None
    src = None
    target = None
    reject_with = None
    i = 2
    while i < len(toks):
        tok = toks[i]
        if i + 1 >= len(toks):
            return None
        val = toks[i + 1]
        if tok == "-s":
            if src is not None:
                return None
            src = val
        elif tok == "-j":
            if target is not None:
                return None
            target = val
        elif tok == "--reject-with":
            if reject_with is not None:
                return None
            reject_with = val
        else:
            return None
        i += 2
    if src is None or target not in ("DROP", "REJECT"):
        return None
    if reject_with is not None:
        if target != "REJECT" or not re.match(r"^[A-Za-z0-9_-]{1,64}$", reject_with):
            return None
    ip = parse_ip_literal(src, allow_cidr_host=True)
    if ip is None:
        return None
    if chain == "ufw6-user-input" and ":" not in ip:
        return None
    if chain == "ufw-user-input" and ":" in ip:
        return None
    return ip


def collect_ufw_config_source(paths, ufw_active=True):
    """Read UFW config files only (not live kernel rules).

    Absent when neither user rules file exists.  When UFW is not active or
    its service state is unknown, historical deny lines in the config are
    never published as current bans (the source is unknown).  Existing but
    unreadable/truncated file -> unknown source.  Readable files with zero
    qualifying rules -> complete with count 0 (confirmed empty).
    """
    v4_path = paths.get("ufw_user_rules", DEFAULT_PATHS["ufw_user_rules"])
    v6_path = paths.get("ufw_user6_rules", DEFAULT_PATHS["ufw_user6_rules"])
    existing = []
    for p in (v4_path, v6_path):
        try:
            if os.path.isfile(p):
                existing.append(p)
        except OSError:
            pass
    if not existing:
        return None
    if not ufw_active:
        return _source_unknown("ufw-config")
    tokens = []
    unreadable = False
    for p in existing:
        try:
            with open(p, "rb") as f:
                raw = f.read(SECURITY_FILE_MAX + 1)
        except Exception:
            unreadable = True
            continue
        if len(raw) > SECURITY_FILE_MAX:
            unreadable = True
            continue
        text = raw.decode("utf-8", "replace")
        for line in text.splitlines():
            ip = _parse_ufw_rule_line(line)
            if ip is not None:
                tokens.append(ip)
    if unreadable:
        return _source_unknown("ufw-config")
    return _build_source("ufw-config", tokens)


def collect_singbox_source(paths):
    """Read fixed /opt/singbox-protect/blocked_ips when explicitly enabled."""
    path = paths.get("singbox_ledger", DEFAULT_PATHS["singbox_ledger"])
    try:
        with open(path, "rb") as f:
            raw = f.read(SECURITY_FILE_MAX + 1)
    except Exception:
        return _source_unknown("singbox-protect")
    if len(raw) > SECURITY_FILE_MAX:
        return _source_unknown("singbox-protect")
    text = raw.decode("utf-8", "replace")
    tokens = []
    malformed = False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        tok = s.split()[0]
        if parse_ip_literal(tok) is None:
            malformed = True
        else:
            tokens.append(tok)
    return _build_source("singbox-protect", tokens, malformed=malformed)


def _security_overall_status(sources):
    if not sources:
        return "unknown"
    states = [s.get("status") for s in sources]
    if all(st == "unknown" for st in states):
        return "unknown"
    if all(st == "complete" for st in states):
        return "complete"
    return "partial"


def collect_security(runner, config, now_dt, paths):
    now_epoch = now_dt.timestamp()
    firewall, firewall_source = collect_security_firewall(runner)
    ssh = collect_ssh_security(runner, now_epoch)
    sources = []
    sources.extend(collect_fail2ban_sources(runner))
    ufw_enabled = _read_ufw_enabled(paths)
    ufw_active = (firewall == "active" and firewall_source == "ufw-service"
                  and ufw_enabled is not False)
    ufw_source = collect_ufw_config_source(paths, ufw_active=ufw_active)
    if ufw_source is not None:
        sources.append(ufw_source)
    if config.get("singbox_ledger") is True:
        sources.append(collect_singbox_source(paths))

    truncated_sources = False
    if len(sources) > MAX_SECURITY_SOURCES:
        sources = sources[:MAX_SECURITY_SOURCES - 1]
        sources.append({"name": "fail2ban:truncated", "status": "partial",
                        "count": None, "ips": []})
        truncated_sources = True
    status = _security_overall_status(sources)
    # Never publish a complete empty list when the firewall service is
    # inactive or its state is unknown: there is no active service evidence.
    if (status == "complete" and firewall != "active"
            and not any(s.get("ips") for s in sources)):
        status = "partial"
    return {
        "observed_at": fmt_utc(now_dt),
        "status": status,
        "firewall": firewall,
        "firewall_source": firewall_source,
        "ssh": ssh,
        "sources": sources,
    }


def fit_security(obj, limit=SECURITY_LIMIT):
    """Keep security.json <= 16KiB; on overflow mark partial and preserve
    every source's count while dropping IP lists (never fabricate counts)."""
    data = dumps_compact(obj)
    if len(data) <= limit:
        return data
    obj["status"] = "partial"
    for s in obj.get("sources", []):
        if isinstance(s, dict):
            had_ips = bool(s.get("ips"))
            s["ips"] = []
            if had_ips and s.get("status") == "complete":
                s["status"] = "partial"
    data = dumps_compact(obj)
    if len(data) <= limit:
        return data
    # Extremely defensive fallback: names are bounded, so this should not be
    # reached with <=32 sources.  Drop trailing sources, still partial.
    sources = obj.get("sources", [])
    while len(sources) > 0 and len(data) > limit:
        sources.pop()
        data = dumps_compact(obj)
    if len(data) <= limit:
        return data
    # Last resort: keep mandatory keys only.
    minimal = {
        "observed_at": obj.get("observed_at", "1970-01-01T00:00:00Z"),
        "status": "partial",
        "firewall": obj.get("firewall") if obj.get("firewall") in FIREWALL_STATES else "unknown",
        "firewall_source": obj.get("firewall_source") if obj.get("firewall_source") in ("ufw-service", "firewalld-service", "unknown") else "unknown",
        "ssh": dict((k, None) for k in SSH_SECURITY_FIELDS),
        "sources": [],
    }
    return dumps_compact(minimal)


# --------------------------------------------------------------------------
# Size bounds
# --------------------------------------------------------------------------

def dumps_compact(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def fit_fast(obj, limit=FAST_LIMIT):
    data = dumps_compact(obj)
    if len(data) <= limit:
        return data
    containers = obj.get("containers")
    if isinstance(containers, list):
        for c in containers:
            if isinstance(c, dict):
                c.pop("cpu_pct", None)
                c.pop("memory_bytes", None)
        data = dumps_compact(obj)
        if len(data) <= limit:
            return data
        for keep in (32, 16, 8, 4, 1, 0):
            obj["containers"] = containers[:keep]
            data = dumps_compact(obj)
            if len(data) <= limit:
                return data
    services = obj.get("services")
    if isinstance(services, list):
        for keep in (16, 8, 4, 1, 0):
            obj["services"] = services[:keep]
            data = dumps_compact(obj)
            if len(data) <= limit:
                return data
    for key in ("failed_units", "services", "containers"):
        obj.pop(key, None)
        data = dumps_compact(obj)
        if len(data) <= limit:
            return data
    # Last resort: mandatory keys only.
    minimal = {"observed_at": obj.get("observed_at", "1970-01-01T00:00:00Z"),
               "docker": obj.get("docker") if obj.get("docker") in ("ok", "absent", "unknown") else "unknown"}
    return dumps_compact(minimal)


def fit_daily(obj, limit=DAILY_LIMIT):
    data = dumps_compact(obj)
    if len(data) <= limit:
        return data
    if isinstance(obj.get("events"), list):
        obj["events"] = None
        data = dumps_compact(obj)
        if len(data) <= limit:
            return data
    updates = obj.get("updates")
    if isinstance(updates, list):
        for keep in (25, 10, 4, 1, 0):
            obj["updates"] = updates[:keep]
            data = dumps_compact(obj)
            if len(data) <= limit:
                return data
    if isinstance(obj.get("repositories"), list):
        for keep in (16, 8, 4, 1, 0):
            obj["repositories"] = obj["repositories"][:keep]
            data = dumps_compact(obj)
            if len(data) <= limit:
                return data
    for key in ("cert_days", "last_backup_age_hours", "ssh_failed", "banned",
                "index_age_hours", "repositories", "updates", "events"):
        if key in obj:
            obj[key] = None
            data = dumps_compact(obj)
            if len(data) <= limit:
                return data
    minimal = {"observed_at": obj.get("observed_at", "1970-01-01T00:00:00Z"),
               "manager": obj.get("manager") if obj.get("manager") in ("apt", "yum", "unknown") else "unknown",
               "index_state": obj.get("index_state") if obj.get("index_state") in INDEX_STATES else "unknown"}
    return dumps_compact(minimal)


# --------------------------------------------------------------------------
# Secure atomic output
# --------------------------------------------------------------------------

def resolve_helios_gid():
    try:
        return grp.getgrnam("helios-agent").gr_gid
    except KeyError:
        raise RuntimeError("group helios-agent does not exist")


def ensure_runtime_dir(path, gid):
    # Two timers (fast/daily) may race to create /run/helios at boot.
    # makedirs(exist_ok=True) plus an isdir check makes creation idempotent and
    # never removes existing output files.
    try:
        os.makedirs(path, 0o750, exist_ok=True)
    except OSError:
        if not os.path.isdir(path):
            raise
    if hasattr(os, "chown"):
        os.chown(path, 0, gid)
    os.chmod(path, 0o750)


def atomic_write(path, data, mode, uid=None, gid=None):
    directory = os.path.dirname(path) or "."
    tmp = os.path.join(directory, ".%s.tmp.%d" % (os.path.basename(path), os.getpid()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        if uid is not None and gid is not None and hasattr(os, "fchown"):
            os.fchown(fd, uid, gid)
        with os.fdopen(fd, "wb") as f:
            fd = None
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        try:
            dfd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass


def load_state(path):
    try:
        with open(path, "r") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def write_state(path, state, secure=False):
    try:
        data = json.dumps(state, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    except Exception:
        data = b"{}"
    uid = 0 if secure else None
    gid = 0 if secure else None
    atomic_write(path, data, 0o600, uid, gid)


def write_fast(out_dir, data, secure):
    gid = None
    if secure:
        gid = resolve_helios_gid()
        ensure_runtime_dir(out_dir, gid)
    atomic_write(os.path.join(out_dir, "fast.json"), data, 0o640, 0 if secure else None, gid)


def write_daily(out_dir, data, secure):
    gid = None
    if secure:
        gid = resolve_helios_gid()
        ensure_runtime_dir(out_dir, gid)
    atomic_write(os.path.join(out_dir, "daily.json"), data, 0o640, 0 if secure else None, gid)


def write_security(out_dir, data, secure):
    gid = None
    if secure:
        gid = resolve_helios_gid()
        ensure_runtime_dir(out_dir, gid)
    atomic_write(os.path.join(out_dir, "security.json"), data, 0o640,
                 0 if secure else None, gid)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

class PatrolTimeout(Exception):
    pass


def minimal_fast(now_dt):
    return {"observed_at": fmt_utc(now_dt), "docker": "unknown",
            "containers": None, "services": None, "failed_units": None}


def minimal_daily(now_dt):
    return {"observed_at": fmt_utc(now_dt), "manager": "unknown",
            "index_state": "unknown"}


def minimal_security(now_dt):
    return {
        "observed_at": fmt_utc(now_dt),
        "status": "unknown",
        "firewall": "unknown",
        "firewall_source": "unknown",
        "ssh": dict((k, None) for k in SSH_SECURITY_FIELDS),
        "sources": [],
    }


def parse_args(argv):
    ap = argparse.ArgumentParser(prog="helios-patrol.py",
                                 description="Helios local read-only patrol collector")
    ap.add_argument("mode", choices=["fast", "daily", "security"])
    ap.add_argument("--config", default="/etc/helios/patrol.json")
    ap.add_argument("--out-dir", default="/run/helios")
    ap.add_argument("--max-seconds", type=int, default=None)
    return ap.parse_args(argv)


def run_mode(mode, config, out_dir, runner=None, now_dt=None, paths=None,
             secure=False, max_seconds=None):
    """Run one collection mode and write its JSON file.  Returns the object."""
    runner = runner or Runner()
    now_dt = now_dt or utc_now()
    merged_paths = dict(DEFAULT_PATHS)
    if paths:
        merged_paths.update(paths)

    old_handler = None
    if max_seconds and hasattr(signal, "SIGALRM") and hasattr(signal, "alarm"):
        def _alarm(signum, frame):
            raise PatrolTimeout()
        old_handler = signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(int(max_seconds))
    try:
        try:
            if mode == "fast":
                state_path = os.path.join(out_dir, ".patrol-fast-state.json")
                prev_state = load_state(state_path)
                obj, new_state = collect_fast(runner, config, now_dt, merged_paths, prev_state)
                data = fit_fast(obj)
                write_fast(out_dir, data, secure)
                try:
                    write_state(state_path, new_state, secure)
                except Exception:
                    pass
                return obj
            elif mode == "daily":
                obj = collect_daily(runner, config, now_dt, merged_paths)
                data = fit_daily(obj)
                write_daily(out_dir, data, secure)
                return obj
            else:
                obj = collect_security(runner, config, now_dt, merged_paths)
                data = fit_security(obj)
                write_security(out_dir, data, secure)
                return obj
        except PatrolTimeout:
            if mode == "fast":
                obj = minimal_fast(now_dt)
                write_fast(out_dir, fit_fast(obj), secure)
                return obj
            if mode == "daily":
                obj = minimal_daily(now_dt)
                write_daily(out_dir, fit_daily(obj), secure)
                return obj
            obj = minimal_security(now_dt)
            write_security(out_dir, fit_security(obj), secure)
            return obj
    finally:
        if old_handler is not None:
            try:
                signal.alarm(0)
            except Exception:
                pass
            signal.signal(signal.SIGALRM, old_handler)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    config = load_config(args.config)
    secure = (os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0)
    if args.mode == "fast":
        default_max = 45
    elif args.mode == "daily":
        default_max = 90
    else:
        default_max = 45
    max_seconds = args.max_seconds if args.max_seconds is not None else default_max
    try:
        run_mode(args.mode, config, args.out_dir, secure=secure,
                 max_seconds=max_seconds)
    except Exception as exc:
        sys.stderr.write("helios-patrol: %s\n" % (exc,))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
