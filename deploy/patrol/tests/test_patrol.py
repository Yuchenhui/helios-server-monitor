"""Synthetic unit tests for deploy/patrol/helios-patrol.py.

No real host commands, no root, no network.  All command output and filesystem
trees are local fixtures in temporary directories.
"""

import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
PATROL_DIR = os.path.dirname(HERE)
SCRIPT = os.path.join(PATROL_DIR, "helios-patrol.py")


def load_module():
    spec = importlib.util.spec_from_file_location("helios_patrol", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


P = load_module()
NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
NOW_EPOCH = NOW.timestamp()


class FakeResult(object):
    def __init__(self, key, rc, ok, out, timed_out=False, truncated=False):
        self.key = key
        self.rc = rc
        self.ok = ok
        self.out = out
        self.timed_out = timed_out
        self.truncated = truncated


class FakeRunner(object):
    def __init__(self, available=(), responses=None):
        self.available = set(available)
        self.responses = dict(responses or {})
        self.calls = []

    def has(self, key):
        return key in self.available

    def run(self, key, args, timeout=10):
        if key not in P.ALLOWED_COMMANDS:
            raise AssertionError("non-allowlisted command: %s" % key)
        self.calls.append((key, list(args)))
        if key not in self.available:
            return FakeResult(key, None, False, "", False)
        resp = self.responses.get(key)
        if callable(resp):
            resp = resp(args)
        if resp is None:
            return FakeResult(key, 1, True, "", False)
        truncated = False
        if isinstance(resp, list) and resp and isinstance(resp[0], tuple):
            item = resp.pop(0)
            if len(item) == 3:
                rc, out, truncated = item
            else:
                rc, out = item
        elif isinstance(resp, tuple):
            if len(resp) == 3:
                rc, out, truncated = resp
            else:
                rc, out = resp
        else:
            rc, out = resp
        return FakeResult(key, rc, True, out, False, truncated)


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="helios-patrol-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def path(self, *parts):
        return os.path.join(self.tmp, *parts)

    def mkfile(self, rel, content="", mtime=None):
        p = self.path(*rel.split("/"))
        d = os.path.dirname(p)
        if d and not os.path.isdir(d):
            os.makedirs(d)
        with open(p, "w") as f:
            f.write(content)
        if mtime is not None:
            os.utime(p, (mtime, mtime))
        return p


# ---------------------------------------------------------------------------
# fast: Docker + cgroups + services
# ---------------------------------------------------------------------------

class FastDockerTests(TempCase):
    def inspect_line(self, cid, name, image, state, health, restarts, oom):
        return "\t".join([cid, name, image, state, health, str(restarts), oom])

    def test_docker_absent(self):
        r = FakeRunner(available=[])
        docker, containers, state = P.collect_docker(r, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker, "absent")
        self.assertEqual(containers, [])
        self.assertEqual(state, {})

    def test_docker_unreadable_is_unknown(self):
        r = FakeRunner(available=["docker"], responses={"docker": (1, "Cannot connect to the Docker daemon\n")})
        docker, containers, state = P.collect_docker(r, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker, "unknown")
        self.assertIsNone(containers)

    def test_docker_ok_includes_exited_and_maps_enums(self):
        cid1 = "a" * 64
        cid2 = "b" * 64
        cid3 = "c" * 64
        r = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, cid1 + "\n" + cid2 + "\n" + cid3 + "\n"),
                (0, "\n".join([
                    self.inspect_line(cid1, "/demo-api", "demo:1", "running", "healthy", 0, "false"),
                    self.inspect_line(cid2, "/old-job", "demo:1", "exited", "none", 3, "true"),
                    self.inspect_line(cid3, "/odd", "demo:2", "bogus", "", 0, "false"),
                ]) + "\n"),
            ]},
        )
        docker, containers, state = P.collect_docker(r, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker, "ok")
        self.assertEqual([c["name"] for c in containers], ["demo-api", "odd", "old-job"])
        by = {c["name"]: c for c in containers}
        self.assertEqual(by["demo-api"]["state"], "running")
        self.assertEqual(by["demo-api"]["health"], "healthy")
        self.assertFalse(by["demo-api"]["oom"])
        self.assertEqual(by["old-job"]["state"], "exited")
        self.assertEqual(by["old-job"]["health"], "none")
        self.assertEqual(by["old-job"]["restarts"], 3)
        self.assertTrue(by["old-job"]["oom"])
        self.assertEqual(by["odd"]["state"], "unknown")
        self.assertEqual(by["odd"]["health"], "none")
        # No cgroup dirs -> optional numeric fields omitted, never zero.
        self.assertNotIn("memory_bytes", by["demo-api"])
        self.assertNotIn("cpu_pct", by["demo-api"])
        # One ps call + one batched inspect call.
        self.assertEqual([c[0] for c in r.calls], ["docker", "docker"])
        self.assertEqual(r.calls[0][1], ["ps", "-aq", "--no-trunc"])
        self.assertIn("--format", r.calls[1][1])
        self.assertEqual(r.calls[1][1][-3:], [cid1, cid2, cid3])

    def test_cgroup_v2_memory_and_cpu_delta(self):
        cid = "d" * 64
        cg = self.path("cg", "system.slice", "docker-%s.scope" % cid)
        os.makedirs(cg)
        with open(os.path.join(cg, "memory.current"), "w") as f:
            f.write("400000\n")
        with open(os.path.join(cg, "cpu.stat"), "w") as f:
            f.write("usage_usec 1000000\nuser_usec 900000\n")

        r = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, cid + "\n"),
                (0, self.inspect_line(cid, "/api", "demo:1", "running", "healthy", 0, "false") + "\n"),
            ]},
        )
        d1, c1, st1 = P.collect_docker(r, NOW_EPOCH, self.path("cg"), {})
        self.assertEqual(d1, "ok")
        self.assertEqual(c1[0]["memory_bytes"], 400000)
        self.assertNotIn("cpu_pct", c1[0])
        self.assertIn(cid, st1)

        with open(os.path.join(cg, "cpu.stat"), "w") as f:
            f.write("usage_usec 1600000\n")  # +0.6s over 60s = 1.0% of one core
        r2 = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, cid + "\n"),
                (0, self.inspect_line(cid, "/api", "demo:1", "running", "healthy", 0, "false") + "\n"),
            ]},
        )
        d2, c2, st2 = P.collect_docker(r2, NOW_EPOCH + 60, self.path("cg"), st1)
        self.assertEqual(c2[0]["cpu_pct"], 1.0)
        self.assertEqual(st2[cid]["usage_usec"], 1600000)

        # Counter reset -> cpu_pct omitted.
        with open(os.path.join(cg, "cpu.stat"), "w") as f:
            f.write("usage_usec 500\n")
        r3 = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, cid + "\n"),
                (0, self.inspect_line(cid, "/api", "demo:1", "running", "healthy", 0, "false") + "\n"),
            ]},
        )
        d3, c3, _ = P.collect_docker(r3, NOW_EPOCH + 120, self.path("cg"), st2)
        self.assertNotIn("cpu_pct", c3[0])
        self.assertEqual(c3[0]["memory_bytes"], 400000)

    def test_cgroupfs_layout_fallback(self):
        cid = "e" * 64
        cg = self.path("cg", "docker", cid)
        os.makedirs(cg)
        with open(os.path.join(cg, "memory.current"), "w") as f:
            f.write("12345\n")
        r = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, cid + "\n"),
                (0, self.inspect_line(cid, "/x", "img:1", "running", "none", 0, "false") + "\n"),
            ]},
        )
        _, containers, _ = P.collect_docker(r, NOW_EPOCH, self.path("cg"), {})
        self.assertEqual(containers[0]["memory_bytes"], 12345)

    def test_container_cap_64(self):
        ids = ["%064x" % i for i in range(1, 71)]
        inspect_lines = "\n".join(
            self.inspect_line(cid, "/c%02d" % i, "img:1", "running", "none", 0, "false")
            for i, cid in enumerate(ids[:64])
        )
        r = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, "\n".join(ids) + "\n"),
                (0, inspect_lines + "\n"),
            ]},
        )
        docker, containers, _ = P.collect_docker(r, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker, "ok")
        self.assertEqual(len(containers), 64)
        self.assertEqual(r.calls[1][1][-64:], ids[:64])

    def test_malicious_names_and_images(self):
        cid = "f" * 64
        # Unsafe container name: the row cannot be represented, so the list is
        # incomplete -> docker unknown / containers null (never a partial ok).
        r = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, cid + "\n"),
                (0, self.inspect_line(cid, "/bad name; rm -rf /", "ok:1", "running", "none", 0, "false") + "\n"),
            ]},
        )
        docker, containers, _ = P.collect_docker(r, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker, "unknown")
        self.assertIsNone(containers)
        self.assertNotIn("rm -rf", P.dumps_compact({"c": containers}).decode())

        # Unsafe image with a valid container name falls back to "unknown"
        # while the container keeps its observed state and fast stays valid.
        bad_image = "img:1 https://user:pass@host/x"
        r2 = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, cid + "\n"),
                (0, self.inspect_line(cid, "/ok", bad_image, "running", "none", 0, "false") + "\n"),
            ]},
        )
        docker2, containers2, _ = P.collect_docker(r2, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker2, "ok")
        self.assertEqual(len(containers2), 1)
        self.assertEqual(containers2[0]["name"], "ok")
        self.assertEqual(containers2[0]["image"], "unknown")
        self.assertEqual(containers2[0]["state"], "running")
        blob = P.dumps_compact({"containers": containers2}).decode()
        self.assertNotIn("pass", blob)
        self.assertNotIn("https://", blob)

    def test_image_digest_and_registry_port_normalized(self):
        cid1 = "a1" * 32
        cid2 = "b2" * 32
        cid3 = "c3" * 32
        cid4 = "d4" * 32
        lines = "\n".join([
            self.inspect_line(cid1, "/api", "demo/api@sha256:" + "9" * 64, "running", "healthy", 0, "false"),
            self.inspect_line(cid2, "/reg", "registry.example:5000/org/app:1.2", "exited", "none", 1, "false"),
            self.inspect_line(cid3, "/weird", "UPPER/Case:Tag", "running", "none", 0, "false"),
            self.inspect_line(cid4, "/junk", "!!!", "paused", "starting", 0, "false"),
        ]) + "\n"
        r = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, "\n".join([cid1, cid2, cid3, cid4]) + "\n"),
                (0, lines),
            ]},
        )
        docker, containers, _ = P.collect_docker(r, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker, "ok")
        self.assertEqual(len(containers), 4)
        by = {c["name"]: c for c in containers}
        self.assertEqual(by["api"]["image"], "demo/api")
        self.assertEqual(by["api"]["state"], "running")
        self.assertEqual(by["reg"]["image"], "registry.example:5000/org/app:1.2")
        self.assertEqual(by["reg"]["state"], "exited")
        self.assertEqual(by["weird"]["image"], "upper/case:Tag")
        self.assertEqual(by["junk"]["image"], "unknown")
        for c in containers:
            self.assertRegex(c["image"], P.RE_IMAGE.pattern)

    def test_image_reference_patterns_match_protocol(self):
        self.assertTrue(P.RE_IMAGE.match("registry.example/org/app:1.2"))
        self.assertTrue(P.RE_IMAGE.match("host:5000/app"))
        self.assertFalse(P.RE_IMAGE.match("app@sha256:abc"))
        self.assertTrue(P.RE_VERSION.match("1:2.3.4~rc1-1+deb12u1"))
        self.assertTrue(P.RE_VERSION.match("1.2-1:amd64"))
        self.assertTrue(P.RE_VERSION.match("2.9.1-1.el8_9"))
        self.assertFalse(P.RE_VERSION.match("1.0/2"))
        self.assertTrue(P.RE_PKG.match("libssl_1.1"))
        self.assertFalse(P.RE_PKG.match("bad:name"))
        self.assertFalse(P.RE_REPO.match("repo:alias"))
        self.assertEqual(P.sanitize_alias("repo:alias"), "repo-alias")

    def test_inspect_template_uses_index_health(self):
        # Docker 29: .State.Health errors ("map has no entry for key Health")
        # when no HEALTHCHECK is defined; index/with must be used instead.
        self.assertIn('index .State "Health"', P.INSPECT_FMT)
        self.assertNotIn(".State.Health", P.INSPECT_FMT)
        self.assertIn("{{with index", P.INSPECT_FMT)

    def test_partial_stdout_with_rc1_is_unknown(self):
        ids = ["%064x" % i for i in range(1, 6)]
        partial = "\n".join(
            self.inspect_line(cid, "/c%d" % i, "img:1", "running", "none", 0, "false")
            for i, cid in enumerate(ids[:3])
        ) + "\n"
        r = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, "\n".join(ids) + "\n"),
                (1, partial),
            ]},
        )
        docker, containers, state = P.collect_docker(r, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker, "unknown")
        self.assertIsNone(containers)
        self.assertEqual(state, {})

    def test_rc0_missing_ids_is_unknown(self):
        ids = ["%064x" % i for i in range(1, 6)]
        partial = "\n".join(
            self.inspect_line(cid, "/c%d" % i, "img:1", "running", "none", 0, "false")
            for i, cid in enumerate(ids[:3])
        ) + "\n"
        r = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, "\n".join(ids) + "\n"),
                (0, partial),
            ]},
        )
        docker, containers, _ = P.collect_docker(r, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker, "unknown")
        self.assertIsNone(containers)

    def test_malformed_or_duplicate_line_is_unknown(self):
        ids = ["%064x" % i for i in range(1, 4)]
        good = self.inspect_line(ids[0], "/a", "img:1", "running", "none", 0, "false")
        malformed = "\t".join([ids[1], "/b", "img:1"])
        r = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, "\n".join(ids) + "\n"),
                (0, good + "\n" + malformed + "\n" + self.inspect_line(ids[2], "/c", "img:1", "running", "none", 0, "false") + "\n"),
            ]},
        )
        docker, containers, _ = P.collect_docker(r, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker, "unknown")
        self.assertIsNone(containers)

        dup = "\n".join([
            self.inspect_line(ids[0], "/a", "img:1", "running", "none", 0, "false"),
            self.inspect_line(ids[1], "/b", "img:1", "running", "none", 0, "false"),
            self.inspect_line(ids[1], "/c", "img:1", "running", "none", 0, "false"),
        ]) + "\n"
        r2 = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, "\n".join(ids) + "\n"),
                (0, dup),
            ]},
        )
        docker2, containers2, _ = P.collect_docker(r2, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker2, "unknown")
        self.assertIsNone(containers2)

        bad_name = "\n".join([
            self.inspect_line(ids[0], "/a", "img:1", "running", "none", 0, "false"),
            self.inspect_line(ids[1], "/b", "img:1", "running", "none", 0, "false"),
            self.inspect_line(ids[2], "/bad name", "img:1", "running", "none", 0, "false"),
        ]) + "\n"
        r3 = FakeRunner(
            available=["docker"],
            responses={"docker": [
                (0, "\n".join(ids) + "\n"),
                (0, bad_name),
            ]},
        )
        docker3, containers3, _ = P.collect_docker(r3, NOW_EPOCH, self.tmp, {})
        self.assertEqual(docker3, "unknown")
        self.assertIsNone(containers3)


class FastServicesTests(TempCase):
    def test_services_whitelist_and_failed_units(self):
        r = FakeRunner(
            available=["systemctl"],
            responses={"systemctl": lambda args: (
                (0, "Id=ssh.service\nActiveState=active\n\nId=cron.service\nActiveState=weird\n")
                if "show" in args else (0, "a.service loaded failed failed A\nb.service loaded failed failed B\n")
            )},
        )
        cfg = {"services": ["ssh.service", "cron.service", "missing.service"]}
        fast, _ = P.collect_fast(r, cfg, NOW, P.DEFAULT_PATHS, {})
        self.assertEqual(fast["services"], [
            {"name": "ssh.service", "state": "active"},
            {"name": "cron.service", "state": "unknown"},
            {"name": "missing.service", "state": "unknown"},
        ])
        self.assertEqual(fast["failed_units"], 2)
        show_calls = [c for c in r.calls if "show" in c[1]]
        self.assertEqual(len(show_calls), 1)  # batched, no N+1
        self.assertEqual(show_calls[0][1][-3:], ["ssh.service", "cron.service", "missing.service"])

    def test_services_not_configured_is_null(self):
        r = FakeRunner(available=[])
        fast, _ = P.collect_fast(r, {"services": None}, NOW, P.DEFAULT_PATHS, {})
        self.assertIsNone(fast["services"])
        self.assertIsNone(fast["failed_units"])
        self.assertEqual(fast["observed_at"], "2026-12-25T12:00:00Z")


# ---------------------------------------------------------------------------
# daily: apt
# ---------------------------------------------------------------------------

class DailyAptTests(TempCase):
    def make_apt_tree(self):
        os.makedirs(self.path("lists"))
        os.makedirs(self.path("sources.d"))
        dpkg_status = self.mkfile("dpkg/status", "Package: base-files\nStatus: install ok installed\n")
        lists = self.path("lists")
        self.mkfile("sources.list",
                    "deb [arch=amd64] http://deb.debian.org/debian trixie main\n"
                    "deb-src http://deb.debian.org/debian trixie main\n")
        self.mkfile("sources.d/debian-security.list",
                    "deb http://security.debian.org/debian-security trixie-security main\n")
        self.mkfile("lists/deb.debian.org_debian_dists_trixie_InRelease",
                    "Date: Fri, 25 Dec 2026 00:00:00 UTC\nValid-Until: Sun, 27 Dec 2026 00:00:00 UTC\n",
                    mtime=NOW_EPOCH - 2.5 * 3600)
        self.mkfile("lists/security.debian.org_debian-security_dists_trixie-security_InRelease",
                    "Date: Fri, 25 Dec 2026 00:00:00 UTC\nValid-Until: Sun, 27 Dec 2026 00:00:00 UTC\n",
                    mtime=NOW_EPOCH - 2.5 * 3600)
        paths = dict(P.DEFAULT_PATHS)
        paths.update({
            "dpkg_status": dpkg_status,
            "apt_lists": lists,
            "apt_sources": self.path("sources.list"),
            "apt_sources_d": self.path("sources.d"),
            "dpkg_log": self.path("dpkg.log"),
            "reboot_required": [self.path("reboot-required")],
        })
        return paths

    def test_apt_packages_events_repos(self):
        paths = self.make_apt_tree()
        self.mkfile("dpkg.log", "\n".join([
            "2026-12-24 10:00:00 install demo-pkg:amd64 <none> 1:2.0-1~deb13u1",
            "2026-12-24 10:00:01 status installed demo-pkg:amd64 1:2.0-1~deb13u1",
            "2026-12-25 09:00:00 upgrade libfoo:amd64 1.0+deb13u1 1.1+deb13u1",
            "2026-12-25 09:10:00 remove oldpkg:amd64 0.9-1 <none>",
            "2026-12-25 09:20:00 install bad pkg https://user:secret@host/x 1.0",
        ]) + "\n")
        self.mkfile("dpkg.log.1", "2026-12-20 01:00:00 install rotated:amd64 <none> 2.0\n")
        apt_out = "\n".join([
            "Listing...",
            "bind9-dnsutils/stable-security 1:9.20.23-1~deb13u1 amd64 [upgradable from: 1:9.20.21-1~deb13u1]",
            "libnghttp2-14/stable-security 1.64.0-1.1+deb13u1 amd64 [upgradable from: 1.64.0-1.1]",
            "libgnutls30t64/stable-security 3.8.9-3+deb13u4 amd64 [upgradable from: 3.8.9-3+deb13u3]",
            "evil/stable 1.0;rm -rf / amd64 [upgradable from: 0.1]",
            "leak/stable https://user:secret@host/x amd64 [upgradable from: 0.1]",
        ]) + "\n"
        r = FakeRunner(available=["apt", "ufw", "fail2ban-client", "journalctl"], responses={
            "apt": (0, apt_out),
            "ufw": (0, "Status: active\n"),
            "fail2ban-client": (0, "Currently banned:\t2\nTotal banned:\t5\n"),
            "journalctl": (0, "Failed password for root from 1.2.3.4\nInvalid user x\nAccepted publickey\n"),
        })
        daily = P.collect_daily(r, {"services": None, "cert_paths": [], "backup_paths": [],
                                    "index_stale_hours": 48.0, "repo_stale_hours": 48.0},
                                NOW, paths)
        self.assertEqual(daily["observed_at"], "2026-12-25T12:00:00Z")
        self.assertEqual(daily["manager"], "apt")
        self.assertEqual(daily["index_state"], "ok")
        self.assertEqual(daily["index_age_hours"], 2.5)
        self.assertEqual(daily["pending"], 3)
        self.assertEqual([u["name"] for u in daily["updates"]],
                         ["bind9-dnsutils", "libgnutls30t64", "libnghttp2-14"])
        self.assertEqual(daily["updates"][0]["version"], "1:9.20.23-1~deb13u1")
        self.assertEqual(daily["updates"][2]["version"], "1.64.0-1.1+deb13u1")
        self.assertFalse(daily["reboot_required"])
        # events newest first, rotated included, malicious skipped
        names = [e["name"] for e in daily["events"]]
        self.assertEqual(names[:4], ["oldpkg", "libfoo", "demo-pkg", "rotated"])
        self.assertEqual(daily["events"][0]["action"], "remove")
        self.assertEqual(daily["events"][0]["version"], "0.9-1")
        self.assertEqual(daily["events"][1]["action"], "upgrade")
        self.assertEqual(daily["events"][1]["version"], "1.1+deb13u1")
        self.assertEqual(daily["events"][2]["action"], "install")
        self.assertEqual(daily["events"][2]["version"], "1:2.0-1~deb13u1")
        # repositories
        repos = {x["name"]: x for x in daily["repositories"]}
        self.assertIn("debian-security", repos)
        self.assertIn("sources", repos)
        self.assertEqual(repos["debian-security"]["state"], "ok")
        self.assertEqual(repos["debian-security"]["age_hours"], 2.5)
        for r in daily["repositories"]:
            self.assertRegex(r["name"], r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
        # security fields
        self.assertEqual(daily["ssh_failed"], 2)
        self.assertEqual(daily["banned"], 2)
        self.assertEqual(daily["firewall"], "active")
        # no secrets leaked
        blob = P.dumps_compact(daily).decode()
        self.assertNotIn("secret", blob)
        self.assertNotIn("user:", blob)
        self.assertNotIn("http://", blob)
        self.assertNotIn("https://", blob)

    def test_index_valid_until_expired_is_stale(self):
        paths = self.make_apt_tree()
        self.mkfile("lists/deb.debian.org_debian_dists_trixie_InRelease",
                    "Valid-Until: Thu, 24 Dec 2026 00:00:00 UTC\n", mtime=NOW_EPOCH - 60)
        age, state, repos = P.collect_apt_state(paths, NOW_EPOCH, 48.0)
        self.assertEqual(state, "stale")
        self.assertEqual(age, 2.5)  # oldest enabled index (security repo)
        by = {r["name"]: r for r in repos}
        self.assertEqual(by["sources"]["state"], "stale")
        self.assertEqual(by["debian-security"]["state"], "ok")

    def test_index_age_threshold_without_valid_until(self):
        paths = self.make_apt_tree()
        self.mkfile("lists/deb.debian.org_debian_dists_trixie_InRelease",
                    "Date: old\n", mtime=NOW_EPOCH - 72 * 3600)
        self.mkfile("lists/security.debian.org_debian-security_dists_trixie-security_InRelease",
                    "Date: old\n", mtime=NOW_EPOCH - 72 * 3600)
        age, state, _ = P.collect_apt_state(paths, NOW_EPOCH, 48.0)
        self.assertEqual(state, "stale")
        self.assertEqual(age, 72.0)
        # Default conservative threshold is 180 days (4320h), not 48h.
        age2, state2, _ = P.collect_apt_state(paths, NOW_EPOCH, P.DEFAULT_STALE_HOURS)
        self.assertEqual(state2, "ok")
        self.assertEqual(age2, 72.0)
        self.assertEqual(P.DEFAULT_STALE_HOURS, 4320.0)

    def test_index_unknown_when_lists_empty_or_missing(self):
        paths = self.make_apt_tree()
        shutil.rmtree(paths["apt_lists"])
        age, state, repos = P.collect_apt_state(paths, NOW_EPOCH, 4320.0)
        self.assertIsNone(age)
        self.assertEqual(state, "unknown")
        self.assertEqual(len(repos), 2)
        self.assertTrue(all(r["state"] == "unknown" for r in repos))

    def test_same_suite_different_sources_not_mismatched(self):
        paths = self.make_apt_tree()
        os.unlink(self.path("sources.d", "debian-security.list"))
        # Two different URIs both use suite "stable"; only b.example has a
        # fresh index.  a.example must stay unknown, never borrow b's file.
        self.mkfile("sources.list", "deb http://a.example/debian stable main\n")
        self.mkfile("sources.d/other.list", "deb http://b.example/debian stable main\n")
        self.mkfile("lists/b.example_debian_dists_stable_InRelease",
                    "Valid-Until: Sun, 27 Dec 2026 00:00:00 UTC\n",
                    mtime=NOW_EPOCH - 3600)
        age, state, repos = P.collect_apt_state(paths, NOW_EPOCH, 4320.0)
        by = {r["name"]: r for r in repos}
        self.assertEqual(by["sources"]["state"], "unknown")
        self.assertIsNone(by["sources"]["age_hours"])
        self.assertEqual(by["other"]["state"], "ok")
        self.assertEqual(by["other"]["age_hours"], 1.0)
        self.assertEqual(state, "unknown")
        self.assertEqual(age, 1.0)

    def test_missing_index_not_hidden_by_fresh_other_source(self):
        paths = self.make_apt_tree()
        # Drop security InRelease; debian index is fresh. Overall must be
        # unknown, not ok from the fresh source's timestamp.
        os.unlink(self.path("lists", "security.debian.org_debian-security_dists_trixie-security_InRelease"))
        age, state, repos = P.collect_apt_state(paths, NOW_EPOCH, 4320.0)
        by = {r["name"]: r for r in repos}
        self.assertEqual(by["sources"]["state"], "ok")
        self.assertEqual(by["debian-security"]["state"], "unknown")
        self.assertEqual(state, "unknown")
        self.assertEqual(age, 2.5)
        # Stale wins over unknown.
        self.mkfile("lists/deb.debian.org_debian_dists_trixie_InRelease",
                    "Valid-Until: Thu, 24 Dec 2026 00:00:00 UTC\n", mtime=NOW_EPOCH - 60)
        age2, state2, _ = P.collect_apt_state(paths, NOW_EPOCH, 4320.0)
        self.assertEqual(state2, "stale")

    def test_repo_alias_never_has_colon(self):
        paths = self.make_apt_tree()
        self.mkfile("repos.d/team.repo", "[team:repo]\nname=Team\nbaseurl=http://x/y\n")
        ypaths = dict(P.DEFAULT_PATHS)
        ypaths.update({"yum_repos": self.path("repos.d"), "dnf_cache": self.path("dnf"),
                       "yum_cache": self.path("yum")})
        repos = P.yum_repositories(ypaths, NOW_EPOCH, 4320.0)
        self.assertEqual([r["name"] for r in repos], ["team-repo"])
        for r in repos:
            self.assertRegex(r["name"], r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
            self.assertNotIn(":", r["name"])
        for e in P.apt_source_entries(paths):
            self.assertNotIn(":", e["alias"])

    def test_deb822_sources_multiple_stanzas(self):
        paths = self.make_apt_tree()
        os.unlink(self.path("sources.d", "debian-security.list"))
        with open(paths["apt_sources"], "w") as f:
            f.write("")
        self.mkfile("sources.d/debian.sources",
                    "Types: deb\nURIs: http://deb.debian.org/debian\n"
                    "Suites: trixie\nComponents: main\n\n"
                    "Types: deb\nURIs: http://security.debian.org/debian-security\n"
                    "Suites: trixie-security\nComponents: main\n")
        self.mkfile("lists/deb.debian.org_debian_dists_trixie_InRelease",
                    "Valid-Until: Sun, 27 Dec 2026 00:00:00 UTC\n", mtime=NOW_EPOCH - 3600)
        self.mkfile("lists/security.debian.org_debian-security_dists_trixie-security_InRelease",
                    "Valid-Until: Sun, 27 Dec 2026 00:00:00 UTC\n", mtime=NOW_EPOCH - 3600)
        entries = P.apt_source_entries(paths)
        self.assertEqual([e["alias"] for e in entries], ["debian", "debian-2"])
        age, state, repos = P.collect_apt_state(paths, NOW_EPOCH, 4320.0)
        self.assertEqual(state, "ok")
        self.assertEqual(len(repos), 2)
        self.assertEqual(age, 1.0)

    def test_apt_literal_star_is_encoded_and_disabled_sources_are_ignored(self):
        paths = self.make_apt_tree()
        self.mkfile("sources.d/vendor.sources",
                    "Types: deb\nURIs: https://repo.example\nSuites: *\nComponents: *\n\n"
                    "Types: deb\nURIs: https://unused.example\nSuites: disabled\nEnabled: no\n")
        self.mkfile("lists/repo.example_dists_stable_InRelease", "Date: today\n", NOW_EPOCH)
        def vendor():
            repos = P.collect_apt_state(paths, NOW_EPOCH, 4320)[2]
            return [(r["name"], r["state"]) for r in repos if r["name"].startswith("vendor")]
        self.assertEqual(vendor(), [("vendor", "unknown")])
        self.mkfile("lists/repo.example_dists_%2a_InRelease", "Codename: *\n", NOW_EPOCH)
        self.assertEqual(vendor(), [("vendor", "ok")])

    def test_apt_command_failure_keeps_index_but_null_pending(self):
        paths = self.make_apt_tree()
        r = FakeRunner(available=["apt"], responses={"apt": (1, "E: boom\n")})
        daily = P.collect_daily(r, {"services": None, "cert_paths": [], "backup_paths": [],
                                    "index_stale_hours": 48.0, "repo_stale_hours": 48.0},
                                NOW, paths)
        self.assertEqual(daily["index_state"], "ok")
        self.assertIsNone(daily["pending"])
        self.assertIsNone(daily["updates"])
        self.assertIsNone(daily["events"])
        self.assertEqual(daily["firewall"], "unknown")
        self.assertIsNone(daily["banned"])
        self.assertIsNone(daily["ssh_failed"])


# ---------------------------------------------------------------------------
# daily: yum / dnf
# ---------------------------------------------------------------------------

class DailyYumTests(TempCase):
    def test_disabled_yum_repos_do_not_hide_enabled_ones_or_share_cache(self):
        self.mkfile("repos.d/os.repo",
                    "".join("[debug-%d]\nenabled=0\n" % i for i in range(35)) +
                    "[epel]\nenabled = 1\n[epel-modular]\nname=Modular\n[unused]\nenabled = false\n")
        self.mkfile("dnf/epel-modular-0123456789abcdef/repodata/repomd.xml", "data", NOW_EPOCH)
        repos = P.yum_repositories({"yum_repos": self.path("repos.d"),
                                    "dnf_cache": self.path("dnf")}, NOW_EPOCH, 4320)
        self.assertEqual([(r["name"], r["state"]) for r in repos],
                         [("epel", "unknown"), ("epel-modular", "ok")])

    def test_yum_dnf_local_cache(self):
        cache = self.path("dnf")
        repomd = self.mkfile("dnf/repos/baseos/repodata/repomd.xml", "<repomd/>",
                             mtime=NOW_EPOCH - 3.0 * 3600)
        self.assertIsNotNone(repomd)
        self.mkfile("dnf/baseos/cache", "", mtime=NOW_EPOCH - 3.0 * 3600)
        os.utime(self.path("dnf", "baseos"), (NOW_EPOCH - 3.0 * 3600, NOW_EPOCH - 3.0 * 3600))
        self.mkfile("dnf.repo", "[baseos]\nname=BaseOS\nbaseurl=http://secret.example/repo\n")
        self.mkfile("repos.d/baseos.repo", "[baseos]\nname=BaseOS\nbaseurl=http://user:pw@mirror/repo\n")
        self.mkfile("dnf.log", "\n".join([
            "2026-12-25T08:00:00+0000 INFO Installed: demo-1.2-3.el8.x86_64",
            "2026-12-25T09:00:00+0000 INFO Upgraded: old-1.0-1.el8.x86_64 -> old-1.1-1.el8.x86_64",
            "2026-12-25T09:30:00+0000 INFO Removed: gone-0.5-2.el8.noarch",
        ]) + "\n")
        check_out = "\n".join([
            "Last metadata expiration check: 0:00:01 ago.",
            "bind-utils.x86_64   32:9.11.36-8.el8   baseos",
            "openssl-libs.x86_64  1:1.1.1k-12.el8  baseos",
        ]) + "\n"
        r = FakeRunner(
            available=["dnf", "firewall-cmd", "needs-restarting"],
            responses={
                "dnf": (100, check_out),
                "firewall-cmd": (0, "running\n"),
                "needs-restarting": (1, ""),
            },
        )
        paths = dict(P.DEFAULT_PATHS)
        paths.update({
            "dpkg_status": self.path("no-dpkg-status"),
            "apt_lists": self.path("no-lists"),
            "dnf_cache": cache,
            "yum_cache": self.path("no-yum-cache"),
            "dnf_log": self.path("dnf.log"),
            "yum_log": self.path("no-yum.log"),
            "yum_repos": self.path("repos.d"),
            "reboot_required": [self.path("no-reboot-required")],
        })
        daily = P.collect_daily(r, {"services": None, "cert_paths": [], "backup_paths": [],
                                    "index_stale_hours": 48.0, "repo_stale_hours": 48.0},
                                NOW, paths)
        self.assertEqual(daily["manager"], "yum")
        self.assertEqual(daily["index_state"], "ok")
        self.assertEqual(daily["index_age_hours"], 3.0)
        self.assertEqual(daily["pending"], 2)
        self.assertEqual([u["name"] for u in daily["updates"]], ["bind-utils", "openssl-libs"])
        self.assertEqual(daily["updates"][0]["version"], "32:9.11.36-8.el8")
        self.assertEqual(daily["firewall"], "active")
        self.assertTrue(daily["reboot_required"])
        names = [e["name"] for e in daily["events"]]
        self.assertEqual(names, ["gone", "old", "demo"])
        self.assertEqual([e["action"] for e in daily["events"]], ["remove", "upgrade", "install"])
        self.assertEqual(daily["events"][0]["version"], "0.5-2.el8")
        repos = {x["name"]: x for x in daily["repositories"]}
        self.assertEqual(repos["baseos"]["state"], "ok")
        self.assertEqual(repos["baseos"]["age_hours"], 3.0)
        blob = P.dumps_compact(daily).decode()
        self.assertNotIn("secret", blob)
        self.assertNotIn("mirror", blob)
        self.assertNotIn("http://", blob)
        # offline flag is used
        self.assertIn("-C", r.calls[0][1])

    def test_yum_events_from_yum_log(self):
        self.mkfile("yum.log", "\n".join([
            "Dec 20 01:02:03 Installed: foo-1.0-1.el8.x86_64",
            "Dec 24 05:06:07 Updated: bar-1.0-1.el8.x86_64",
            "Dec 24 05:07:00 Erased: baz-2.0-1.el8.noarch",
        ]) + "\n")
        paths = dict(P.DEFAULT_PATHS)
        paths.update({"dnf_log": self.path("no-dnf.log"), "yum_log": self.path("yum.log")})
        events = P.yum_events(paths, NOW_EPOCH)
        self.assertEqual([e["name"] for e in events], ["baz", "bar", "foo"])
        self.assertEqual([e["action"] for e in events], ["remove", "upgrade", "install"])
        self.assertTrue(all(e["at"].endswith("Z") for e in events))


# ---------------------------------------------------------------------------
# daily: certs, backups, security, reboot
# ---------------------------------------------------------------------------

class DailyMiscTests(TempCase):
    def test_cert_days_from_fixture_and_missing(self):
        fixture = os.path.join(HERE, "fixtures", "test-cert.pem")
        r = FakeRunner(available=[])
        cfg = {"cert_paths": [fixture, self.path("missing.pem"), self.path("garbage.pem")]}
        self.mkfile("garbage.pem", "not a certificate\n")
        days = P.collect_cert_days(r, cfg, NOW)
        self.assertIsInstance(days, int)
        self.assertGreater(days, 0)
        self.assertIsNone(P.collect_cert_days(r, {"cert_paths": []}, NOW))
        self.assertIsNone(P.collect_cert_days(r, {"cert_paths": [self.path("missing.pem")]}, NOW))

    def test_parse_not_after_expired(self):
        exp = P.parse_not_after("Dec 20 00:00:00 2026 GMT")
        self.assertIsNotNone(exp)
        delta = (exp - NOW).total_seconds() / 86400.0
        self.assertLess(delta, 0)
        self.assertIsNone(P.parse_not_after("garbage"))

    def test_cert_days_negative_preserved(self):
        orig = P.cert_expiry_days
        try:
            P.cert_expiry_days = lambda runner, path, now_dt: -5
            self.assertEqual(P.collect_cert_days(FakeRunner(), {"cert_paths": ["/x"]}, NOW), -5)
            P.cert_expiry_days = lambda runner, path, now_dt: -2000000
            self.assertEqual(P.collect_cert_days(FakeRunner(), {"cert_paths": ["/x"]}, NOW), -1000000)
        finally:
            P.cert_expiry_days = orig

    def test_backup_age(self):
        old = NOW_EPOCH - 10 * 3600
        self.mkfile("backups/old.bak", "x", mtime=old)
        new = NOW_EPOCH - 3.5 * 3600
        self.mkfile("backups/new.bak", "x", mtime=new)
        self.mkfile("single.tgz", "x", mtime=NOW_EPOCH - 1.0 * 3600)
        cfg = {"backup_paths": [self.path("backups"), self.path("single.tgz")]}
        self.assertEqual(P.collect_backup_age(cfg, NOW_EPOCH), 1.0)
        cfg2 = {"backup_paths": [self.path("backups")]}
        self.assertEqual(P.collect_backup_age(cfg2, NOW_EPOCH), 3.5)
        cfg3 = {"backup_paths": [self.path("nope")]}
        self.assertIsNone(P.collect_backup_age(cfg3, NOW_EPOCH))
        # glob support
        cfg4 = {"backup_paths": [self.path("*.tgz")]}
        self.assertEqual(P.collect_backup_age(cfg4, NOW_EPOCH), 1.0)

    def test_firewall_variants(self):
        self.assertEqual(P.collect_firewall(FakeRunner(available=["ufw"], responses={"ufw": (0, "Status: active\n")})), "active")
        self.assertEqual(P.collect_firewall(FakeRunner(available=["ufw"], responses={"ufw": (0, "Status: inactive\n")})), "inactive")
        self.assertEqual(P.collect_firewall(FakeRunner(available=["ufw", "firewall-cmd"],
                                                       responses={"ufw": (1, "ERROR\n"), "firewall-cmd": (0, "running\n")})), "active")
        self.assertEqual(P.collect_firewall(FakeRunner(available=["firewall-cmd"],
                                                       responses={"firewall-cmd": (252, "not running\n")})), "inactive")
        self.assertEqual(P.collect_firewall(FakeRunner(available=[])), "unknown")

    def test_banned_variants(self):
        r = FakeRunner(available=["fail2ban-client"],
                       responses={"fail2ban-client": (0, "Currently banned:\t4\nTotal banned:\t9\n")})
        self.assertEqual(P.collect_banned(r), 4)
        self.assertIsNone(P.collect_banned(FakeRunner(available=[])))
        r2 = FakeRunner(available=["fail2ban-client"],
                        responses={"fail2ban-client": (255, "Sorry but the jail 'sshd' does not exist\n")})
        self.assertIsNone(P.collect_banned(r2))

    def test_ssh_daily_rejects_partial_counts(self):
        for result in [(0, "Invalid user example\n", True),
                       (0, "Accepted publickey\n" * P.JOURNAL_MAX_LINES)]:
            runner = FakeRunner(available=["journalctl"], responses={"journalctl": result})
            self.assertIsNone(P.collect_ssh_failed(runner))

    def test_ssh_failed_counts_only_failures(self):
        out = ("Failed password for root from 1.1.1.1\n"
               "Invalid user admin from 2.2.2.2\n"
               "Failed password for invalid user admin from 2.2.2.2\n"
               "Accepted publickey for root\n"
               "session opened for user root\n"
               "Failed password for root from 3.3.3.3\n")
        r = FakeRunner(available=["journalctl"], responses={"journalctl": (0, out)})
        # Failed-for-invalid-user is excluded; Invalid user and non-invalid
        # Failed password lines count.
        self.assertEqual(P.collect_ssh_failed(r), 3)
        self.assertIsNone(P.collect_ssh_failed(FakeRunner(available=[])))
        r3 = FakeRunner(available=["journalctl"], responses={"journalctl": (1, "")})
        self.assertIsNone(P.collect_ssh_failed(r3))
        # Empty journal is not evidence of zero failures.
        r_empty = FakeRunner(available=["journalctl"], responses={"journalctl": (0, "")})
        self.assertIsNone(P.collect_ssh_failed(r_empty))
        # Non-empty journal without failure lines is a reliable zero.
        r_zero = FakeRunner(available=["journalctl"],
                            responses={"journalctl": (0, "Accepted publickey for root\n")})
        self.assertEqual(P.collect_ssh_failed(r_zero), 0)

    def test_reboot_required(self):
        self.mkfile("reboot-required", "*** Reboot required\n")
        paths = dict(P.DEFAULT_PATHS)
        paths["reboot_required"] = [self.path("reboot-required")]
        self.assertTrue(P.apt_reboot_required(paths))
        paths["reboot_required"] = [self.path("absent")]
        self.assertFalse(P.apt_reboot_required(paths))

    def test_manager_unknown(self):
        paths = dict(P.DEFAULT_PATHS)
        paths.update({
            "dpkg_status": self.path("nope"),
            "apt_lists": self.path("nope2"),
            "dnf_cache": self.path("nope3"),
            "yum_cache": self.path("nope4"),
            "dnf_log": self.path("nope5"),
            "yum_log": self.path("nope6"),
            "yum_repos": self.path("nope7"),
            "reboot_required": [self.path("nope8")],
        })
        daily = P.collect_daily(FakeRunner(available=[]), {"services": None, "cert_paths": [],
                                                           "backup_paths": []}, NOW, paths)
        self.assertEqual(daily["manager"], "unknown")
        self.assertEqual(daily["index_state"], "unknown")
        self.assertIsNone(daily["pending"])
        self.assertIsNone(daily["repositories"])


# ---------------------------------------------------------------------------
# size bounds, sanitization, config, atomic write, run_mode
# ---------------------------------------------------------------------------

class BoundsAndSafetyTests(TempCase):
    def test_fit_fast_bounds_and_core_fields(self):
        containers = []
        for i in range(64):
            containers.append({
                "name": ("c%02d" % i) + "x" * 100,
                "image": "registry.example.test/very/long/image:tag" + "y" * 100,
                "state": "running", "health": "healthy", "restarts": 0, "oom": False,
                "memory_bytes": 123456789, "cpu_pct": 12.34,
            })
        services = [{"name": ("svc%02d.service" % i) + "z" * 60, "state": "active"} for i in range(32)]
        obj = {"observed_at": "2026-12-25T12:00:00Z", "docker": "ok",
               "containers": containers, "services": services, "failed_units": 1}
        data = P.fit_fast(obj)
        self.assertLessEqual(len(data), P.FAST_LIMIT)
        parsed = json.loads(data.decode())
        self.assertEqual(parsed["observed_at"], "2026-12-25T12:00:00Z")
        self.assertEqual(parsed["docker"], "ok")
        self.assertEqual(parsed["failed_units"], 1)

    def test_fit_daily_bounds_and_mandatory(self):
        obj = {
            "observed_at": "2026-12-25T12:00:00Z",
            "manager": "apt",
            "index_state": "ok",
            "index_age_hours": 1.0,
            "pending": 500,
            "updates": [{"name": "pkg%02d" % i + "a" * 100, "version": "1:" + "9" * 50 + "-1~deb13u1"}
                        for i in range(50)],
            "events": [{"at": "2026-12-25T12:00:00Z", "action": "upgrade",
                        "name": "pkg%02d" % i + "b" * 100, "version": "1:" + "9" * 50 + "-1"}
                       for i in range(50)],
            "cert_days": 30,
            "last_backup_age_hours": 2.5,
            "ssh_failed": 3,
            "banned": 1,
            "firewall": "active",
            "reboot_required": False,
            "repositories": [{"name": "repo%02d" % i + "r" * 40, "state": "ok", "age_hours": 2.0}
                             for i in range(32)],
        }
        data = P.fit_daily(obj)
        self.assertLessEqual(len(data), P.DAILY_LIMIT)
        parsed = json.loads(data.decode())
        self.assertEqual(parsed["observed_at"], "2026-12-25T12:00:00Z")
        self.assertEqual(parsed["manager"], "apt")
        self.assertEqual(parsed["index_state"], "ok")

    def test_dumps_compact_no_spaces(self):
        data = P.dumps_compact({"a": 1, "b": None})
        self.assertEqual(data, b'{"a":1,"b":null}')

    def test_load_config_sanitizes(self):
        cfg_path = self.mkfile("patrol.json", json.dumps({
            "services": ["ssh.service", "bad unit; rm", 7],
            "cert_paths": ["/etc/ssl/certs/a.pem", "relative/path", "/x\x00y"],
            "backup_paths": ["/var/backups"],
            "index_stale_hours": 9999,
            "repo_stale_hours": 24,
        }))
        cfg = P.load_config(cfg_path)
        self.assertEqual(cfg["services"], ["ssh.service"])
        self.assertEqual(cfg["cert_paths"], ["/etc/ssl/certs/a.pem"])
        self.assertEqual(cfg["backup_paths"], ["/var/backups"])
        self.assertEqual(cfg["index_stale_hours"], P.DEFAULT_STALE_HOURS)
        self.assertEqual(cfg["repo_stale_hours"], 24.0)

    def test_load_config_missing_or_malformed(self):
        cfg = P.load_config(self.path("missing.json"))
        self.assertIsNone(cfg["services"])
        self.assertEqual(cfg["cert_paths"], [])
        bad = self.mkfile("bad.json", "{not json")
        cfg2 = P.load_config(bad)
        self.assertIsNone(cfg2["services"])
        self.assertEqual(cfg2["index_stale_hours"], P.DEFAULT_STALE_HOURS)

    def test_atomic_write_replaces_and_leaves_no_temp(self):
        target = self.path("fast.json")
        P.atomic_write(target, b'{"a":1}', 0o640)
        P.atomic_write(target, b'{"a":2}', 0o640)
        with open(target, "rb") as f:
            self.assertEqual(f.read(), b'{"a":2}')
        leftovers = [n for n in os.listdir(self.tmp) if n.startswith(".fast.json.tmp")]
        self.assertEqual(leftovers, [])

    @unittest.skipUnless(os.name == "posix", "POSIX permissions only")
    def test_atomic_write_mode_not_group_writable(self):
        target = self.path("daily.json")
        P.atomic_write(target, b"{}", 0o640)
        mode = os.stat(target).st_mode & 0o777
        self.assertEqual(mode, 0o640)
        self.assertFalse(bool(mode & 0o020))  # group write off
        self.assertFalse(bool(mode & 0o002))  # world write off

    def test_ensure_runtime_dir_preserves_existing_output(self):
        out = self.path("run2")
        os.makedirs(out)
        fp = os.path.join(out, "fast.json")
        with open(fp, "w") as f:
            f.write('{"ok":1}')
        calls = []
        had_chown = hasattr(os, "chown")
        orig_chown = getattr(os, "chown", None)
        orig_chmod = os.chmod
        try:
            os.chown = lambda p, u, g: calls.append(("chown", p, u, g))
            os.chmod = lambda p, m: calls.append(("chmod", p, m))
            P.ensure_runtime_dir(out, 4242)
            P.ensure_runtime_dir(out, 4242)  # idempotent / concurrent creation
        finally:
            if had_chown:
                os.chown = orig_chown
            else:
                del os.chown
            os.chmod = orig_chmod
        self.assertTrue(os.path.isfile(fp))
        with open(fp) as f:
            self.assertEqual(f.read(), '{"ok":1}')
        self.assertEqual(calls.count(("chown", out, 0, 4242)), 2)
        self.assertEqual(calls.count(("chmod", out, 0o750)), 2)
        self.assertFalse(any(m & 0o020 for _, _, m in [(c[0], c[1], c[2]) for c in calls if c[0] == "chmod"]))

    def test_ensure_runtime_dir_uses_0750_and_chown(self):
        calls = []
        had_chown = hasattr(os, "chown")
        orig_chown = getattr(os, "chown", None)
        orig_chmod = os.chmod
        try:
            os.chown = lambda p, u, g: calls.append(("chown", p, u, g))
            os.chmod = lambda p, m: calls.append(("chmod", p, m))
            P.ensure_runtime_dir(self.tmp, 4242)
        finally:
            if had_chown:
                os.chown = orig_chown
            else:
                del os.chown
            os.chmod = orig_chmod
        self.assertIn(("chown", self.tmp, 0, 4242), calls)
        self.assertIn(("chmod", self.tmp, 0o750), calls)
        self.assertFalse(bool(0o750 & 0o020))

    def test_resolve_gid_missing_group_fails(self):
        orig = P.grp.getgrnam
        try:
            def boom(name):
                raise KeyError(name)
            P.grp.getgrnam = boom
            with self.assertRaises(RuntimeError):
                P.resolve_helios_gid()
        finally:
            P.grp.getgrnam = orig

    def test_run_mode_fast_and_daily_write_contract(self):
        cid = "1" * 64
        out_dir = self.path("run")
        os.makedirs(out_dir)
        cg = self.path("cg", "system.slice", "docker-%s.scope" % cid)
        os.makedirs(cg)
        with open(os.path.join(cg, "memory.current"), "w") as f:
            f.write("777\n")
        with open(os.path.join(cg, "cpu.stat"), "w") as f:
            f.write("usage_usec 100\n")
        r = FakeRunner(
            available=["docker", "systemctl", "apt", "ufw"],
            responses={
                "docker": [
                    (0, cid + "\n"),
                    (0, "\t".join([cid, "/web", "web:1", "running", "healthy", "0", "false"]) + "\n"),
                ],
                "systemctl": lambda args: (
                    (0, "Id=ssh.service\nActiveState=active\n") if "show" in args
                    else (0, "")),
                "apt": (0, "Listing...\n"),
                "ufw": (0, "Status: active\n"),
            },
        )
        paths = dict(P.DEFAULT_PATHS)
        paths.update({"cgroup_root": self.path("cg"),
                      "dpkg_status": self.mkfile("dpkg/status", "Package: x\n"),
                      "apt_lists": self.path("lists"),
                      "apt_sources": self.path("no-sources"),
                      "apt_sources_d": self.path("no-sources.d"),
                      "dpkg_log": self.path("no-dpkg.log"),
                      "reboot_required": [self.path("no-reboot")]})
        cfg = {"services": ["ssh.service"], "cert_paths": [], "backup_paths": []}
        P.run_mode("fast", cfg, out_dir, runner=r, now_dt=NOW, paths=paths, secure=False)
        P.run_mode("daily", cfg, out_dir, runner=r, now_dt=NOW, paths=paths, secure=False)
        with open(os.path.join(out_dir, "fast.json")) as f:
            fast = json.load(f)
        with open(os.path.join(out_dir, "daily.json")) as f:
            daily = json.load(f)
        self.assertEqual(set(fast.keys()), {"observed_at", "docker", "containers", "services", "failed_units"})
        self.assertEqual(fast["docker"], "ok")
        self.assertEqual(fast["containers"][0]["name"], "web")
        self.assertEqual(fast["containers"][0]["memory_bytes"], 777)
        self.assertNotIn("cpu_pct", fast["containers"][0])
        self.assertEqual(daily["manager"], "apt")
        self.assertEqual(daily["firewall"], "active")
        self.assertTrue(os.path.isfile(os.path.join(out_dir, ".patrol-fast-state.json")))
        # Daily run must not delete or alter fast.json.
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "fast.json")))

    def test_minimal_payloads_keep_mandatory_keys(self):
        f = P.minimal_fast(NOW)
        self.assertEqual(f["observed_at"], "2026-12-25T12:00:00Z")
        self.assertEqual(f["docker"], "unknown")
        d = P.minimal_daily(NOW)
        self.assertEqual(set(d.keys()), {"observed_at", "manager", "index_state"})
        self.assertEqual(d["manager"], "unknown")

    def test_observed_at_format_whole_seconds(self):
        fast, _ = P.collect_fast(FakeRunner(available=[]), {"services": None}, NOW, P.DEFAULT_PATHS, {})
        self.assertRegex(fast["observed_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class SecurityTests(TempCase):
    def sys_responses(self, ufw, firewalld):
        def show(args):
            unit = args[-1]
            if unit == "ufw.service":
                load, active = ufw
            else:
                load, active = firewalld
            return (0, "LoadState=%s\nActiveState=%s\n" % (load, active))
        return {"systemctl": show}

    def test_security_firewall_service_evidence(self):
        r = FakeRunner(available=["systemctl"], responses=self.sys_responses(("loaded", "active"), ("not-found", "inactive")))
        self.assertEqual(P.collect_security_firewall(r), ("active", "ufw-service"))
        r2 = FakeRunner(available=["systemctl"], responses=self.sys_responses(("not-found", "inactive"), ("loaded", "active")))
        self.assertEqual(P.collect_security_firewall(r2), ("active", "firewalld-service"))
        r3 = FakeRunner(available=["systemctl"], responses=self.sys_responses(("loaded", "inactive"), ("not-found", "inactive")))
        self.assertEqual(P.collect_security_firewall(r3), ("inactive", "ufw-service"))
        r4 = FakeRunner(available=["systemctl"], responses=self.sys_responses(("not-found", "inactive"), ("not-found", "inactive")))
        self.assertEqual(P.collect_security_firewall(r4), ("unknown", "unknown"))
        r5 = FakeRunner(available=[])
        self.assertEqual(P.collect_security_firewall(r5), ("unknown", "unknown"))

    def test_daily_firewall_restricted_fallback(self):
        conf = self.mkfile("ufw.conf", "ENABLED=yes\n")
        paths = dict(P.DEFAULT_PATHS)
        paths["ufw_conf"] = conf
        r = FakeRunner(available=["ufw", "systemctl"], responses=dict(
            {"ufw": (1, "ERROR: insufficient permissions\n")},
            **self.sys_responses(("loaded", "active"), ("not-found", "inactive"))))
        self.assertEqual(P.collect_firewall(r, paths), "active")

        conf2 = self.mkfile("ufw-no.conf", "ENABLED=no\n")
        paths["ufw_conf"] = conf2
        r2 = FakeRunner(available=["ufw", "systemctl"], responses=dict(
            {"ufw": (1, "ERROR\n")},
            **self.sys_responses(("loaded", "inactive"), ("not-found", "inactive"))))
        self.assertEqual(P.collect_firewall(r2, paths), "inactive")

    def test_ssh_security_counts_and_no_raw_text(self):
        def ln(ts, msg):
            return "%.6f host sshd[123]: %s" % (ts, msg)
        out = "\n".join([
            ln(NOW_EPOCH - 1800, "Invalid user admin from 192.0.2.23 port 22"),
            ln(NOW_EPOCH - 1800, "Failed password for invalid user admin from 192.0.2.23 port 22"),
            ln(NOW_EPOCH - 7200, "Failed password for root from 192.0.2.24 port 22 ssh2"),
            ln(NOW_EPOCH - 1800, "Failed password for root from 192.0.2.24 port 22 ssh2"),
            ln(NOW_EPOCH - 100, "Accepted publickey for root from 192.0.2.25 port 22"),
            ln(NOW_EPOCH - 90000, "Invalid user old from 192.0.2.26 port 22"),
        ]) + "\n"
        r = FakeRunner(available=["journalctl"], responses={"journalctl": (0, out)})
        ssh = P.collect_ssh_security(r, NOW_EPOCH)
        self.assertEqual(ssh, {
            "failed_1h": 2, "failed_24h": 3, "invalid_24h": 1,
            "password_failed_24h": 2, "accepted_24h": 1,
            "unique_sources_24h": 2,
        })
        args = r.calls[0][1]
        self.assertIn("-o", args)
        self.assertIn("short-unix", args)
        self.assertIn("--since", args)
        self.assertIn("--until", args)
        self.assertIn("-n", args)
        self.assertIn("5000", args)
        blob = P.dumps_compact({"ssh": ssh}).decode()
        self.assertNotIn("admin", blob)
        self.assertNotIn("root", blob)
        self.assertNotIn("Failed", blob)
        self.assertNotIn("192.0.2", blob)

    def test_ssh_security_unprovable_is_all_null(self):
        nulls = dict((k, None) for k in P.SSH_SECURITY_FIELDS)
        self.assertEqual(P.collect_ssh_security(FakeRunner(available=[]), NOW_EPOCH), nulls)
        r_rc = FakeRunner(available=["journalctl"], responses={"journalctl": (1, "boom")})
        self.assertEqual(P.collect_ssh_security(r_rc, NOW_EPOCH), nulls)
        r_empty = FakeRunner(available=["journalctl"], responses={"journalctl": (0, "")})
        self.assertEqual(P.collect_ssh_security(r_empty, NOW_EPOCH), nulls)
        r_trunc = FakeRunner(available=["journalctl"], responses={"journalctl": (0, "1.0 host sshd: x\n", True)})
        self.assertEqual(P.collect_ssh_security(r_trunc, NOW_EPOCH), nulls)
        r_bad = FakeRunner(available=["journalctl"], responses={"journalctl": (0, "not a journal line\n")})
        self.assertEqual(P.collect_ssh_security(r_bad, NOW_EPOCH), nulls)
        old_limit = P.JOURNAL_MAX_LINES
        try:
            P.JOURNAL_MAX_LINES = 2
            out = "\n".join([
                "%.6f host sshd[1]: Invalid user a from 192.0.2.1 port 22" % (NOW_EPOCH - 10),
                "%.6f host sshd[1]: Accepted publickey for root" % (NOW_EPOCH - 10),
            ]) + "\n"
            r_cap = FakeRunner(available=["journalctl"], responses={"journalctl": (0, out)})
            self.assertEqual(P.collect_ssh_security(r_cap, NOW_EPOCH), nulls)
        finally:
            P.JOURNAL_MAX_LINES = old_limit

    def test_ssh_security_missing_source_makes_unique_null(self):
        line = "%.6f host sshd[1]: Failed password for root\n" % (NOW_EPOCH - 10)
        r = FakeRunner(available=["journalctl"], responses={"journalctl": (0, line)})
        ssh = P.collect_ssh_security(r, NOW_EPOCH)
        self.assertEqual(ssh["failed_1h"], 1)
        self.assertEqual(ssh["failed_24h"], 1)
        self.assertEqual(ssh["password_failed_24h"], 1)
        self.assertIsNone(ssh["unique_sources_24h"])

    def test_fail2ban_all_jails_and_limits(self):
        def fb(args):
            if args == ["status"]:
                return (0, "Status\n|- Number of jail: 2\n`- Jail list: sshd, nginx-http-auth\n")
            if args == ["status", "sshd"]:
                return (0, "Status for the jail: sshd\n`- Currently banned: 1\n`- Banned IP list: 192.0.2.23 192.0.2.23\n")
            if args == ["status", "nginx-http-auth"]:
                return (0, "Status for the jail: nginx-http-auth\n`- Currently banned: 2\n`- Banned IP list: 2001:db8::1 bad-ip\n")
            return (1, "")
        r = FakeRunner(available=["fail2ban-client"], responses={"fail2ban-client": fb})
        sources = P.collect_fail2ban_sources(r)
        by = {s["name"]: s for s in sources}
        self.assertEqual(by["fail2ban:sshd"], {
            "name": "fail2ban:sshd", "status": "complete", "count": 1,
            "ips": ["192.0.2.23"]})
        self.assertEqual(by["fail2ban:nginx-http-auth"]["status"], "partial")
        self.assertEqual(by["fail2ban:nginx-http-auth"]["count"], 1)
        self.assertEqual(by["fail2ban:nginx-http-auth"]["ips"], ["2001:db8::1"])

    def test_fail2ban_unreadable_and_truncated(self):
        r = FakeRunner(available=["fail2ban-client"], responses={"fail2ban-client": (255, "error")})
        self.assertEqual(P.collect_fail2ban_sources(r), [
            {"name": "fail2ban:unknown", "status": "unknown", "count": None, "ips": []}])
        self.assertEqual(P.collect_fail2ban_sources(FakeRunner(available=[])), [])

        def fb(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (255, "Sorry but the jail 'sshd' does not exist")
        r2 = FakeRunner(available=["fail2ban-client"], responses={"fail2ban-client": fb})
        self.assertEqual(P.collect_fail2ban_sources(r2)[0]["status"], "unknown")

        # >512 IPs: count preserves total, list caps at 512, status partial.
        many = " ".join("10.%d.%d.%d" % (i // 65536, (i // 256) % 256, i % 256)
                        for i in range(1, 601))
        def fb_many(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (0, "`- Currently banned: 600\n`- Banned IP list: %s\n" % many)
        r3 = FakeRunner(available=["fail2ban-client"], responses={"fail2ban-client": fb_many})
        src = P.collect_fail2ban_sources(r3)[0]
        self.assertEqual(src["status"], "partial")
        self.assertEqual(src["count"], 600)
        self.assertEqual(len(src["ips"]), 512)

    def test_ufw_config_only_full_host_single_ip_denies(self):
        v4 = self.mkfile("ufw/user.rules", "\n".join([
            "# comment",
            "-A ufw-user-input -s 192.0.2.23 -j DROP",
            "-A ufw-user-input -s 192.0.2.24/32 -j DROP",
            "-A ufw-user-input -s 192.0.2.25 -j ACCEPT",
            "-A ufw-user-input -s 192.0.2.26 -p tcp --dport 22 -j DROP",
            "-A ufw-user-input -s 192.0.2.0/24 -j DROP",
            "-A ufw-user-input -s 0.0.0.0/0 -j DROP",
            "-A ufw-user-input -s any -j DROP",
            "-A ufw-user-input -d 192.0.2.27 -j DROP",
            "-A ufw-user-input -s 192.0.2.28 -i eth0 -j DROP",
            "-A ufw-user-input -s 192.0.2.29 -j REJECT --reject-with icmp-port-unreachable",
            "-A ufw-user-input -s 192.0.2.30 -j DROP -m comment --comment x",
            "-A ufw-user-input -s 2001:db8::1 -j DROP",
        ]) + "\n")
        v6 = self.mkfile("ufw/user6.rules", "\n".join([
            "-A ufw6-user-input -s 2001:db8::2 -j DROP",
            "-A ufw6-user-input -s 2001:db8::3/128 -j DROP",
            "-A ufw6-user-input -s 2001:db8::/64 -j DROP",
            "-A ufw6-user-input -s 2001:db8::4 -j ACCEPT",
            "-A ufw6-user-input -s 192.0.2.31 -j DROP",
        ]) + "\n")
        paths = dict(P.DEFAULT_PATHS)
        paths.update({"ufw_user_rules": v4, "ufw_user6_rules": v6})
        src = P.collect_ufw_config_source(paths)
        self.assertEqual(src["name"], "ufw-config")
        self.assertEqual(src["status"], "complete")
        self.assertEqual(src["count"], 5)
        self.assertEqual(src["ips"], ["192.0.2.23", "192.0.2.24", "192.0.2.29",
                                      "2001:db8::2", "2001:db8::3"])

    def test_ufw_config_absent_and_unreadable(self):
        paths = dict(P.DEFAULT_PATHS)
        paths.update({"ufw_user_rules": self.path("none1"), "ufw_user6_rules": self.path("none2")})
        self.assertIsNone(P.collect_ufw_config_source(paths))

        empty = self.mkfile("ufw2/user.rules", "# only comments\n-A ufw-user-input -s 192.0.2.1 -j ACCEPT\n")
        paths["ufw_user_rules"] = empty
        paths["ufw_user6_rules"] = self.path("none2")
        src = P.collect_ufw_config_source(paths)
        self.assertEqual(src["status"], "complete")
        self.assertEqual(src["count"], 0)
        self.assertEqual(src["ips"], [])

        import builtins
        real_open = builtins.open
        target = empty
        def fake_open(path, *a, **k):
            if path == target:
                raise PermissionError("denied")
            return real_open(path, *a, **k)
        builtins.open = fake_open
        try:
            src2 = P.collect_ufw_config_source(paths)
        finally:
            builtins.open = real_open
        self.assertEqual(src2["status"], "unknown")
        self.assertIsNone(src2["count"])
        self.assertEqual(src2["ips"], [])

    def test_singbox_source_opt_in_and_unknown(self):
        ledger = self.mkfile("ledger", "# comment\n192.0.2.23\n2001:db8::1\n192.0.2.23\nnot-an-ip\n")
        paths = dict(P.DEFAULT_PATHS)
        paths["singbox_ledger"] = ledger
        src = P.collect_singbox_source(paths)
        self.assertEqual(src["name"], "singbox-protect")
        self.assertEqual(src["status"], "partial")
        self.assertEqual(src["count"], 2)
        self.assertEqual(src["ips"], ["192.0.2.23", "2001:db8::1"])

        clean = self.mkfile("ledger2", "192.0.2.24\n")
        paths["singbox_ledger"] = clean
        src2 = P.collect_singbox_source(paths)
        self.assertEqual(src2["status"], "complete")
        self.assertEqual(src2["count"], 1)

        paths["singbox_ledger"] = self.path("missing-ledger")
        src3 = P.collect_singbox_source(paths)
        self.assertEqual(src3["status"], "unknown")
        self.assertIsNone(src3["count"])

    def test_security_overall_status_and_collect(self):
        paths = dict(P.DEFAULT_PATHS)
        paths.update({"ufw_user_rules": self.path("n1"), "ufw_user6_rules": self.path("n2"),
                      "singbox_ledger": self.path("n3")})
        empty = P.collect_security(FakeRunner(available=[]), {"singbox_ledger": False},
                                   NOW, paths)
        self.assertEqual(empty["status"], "unknown")
        self.assertEqual(empty["sources"], [])
        self.assertEqual(empty["firewall"], "unknown")
        self.assertEqual(empty["firewall_source"], "unknown")
        self.assertTrue(all(v is None for v in empty["ssh"].values()))

        def fb(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (0, "Currently banned: 1\nBanned IP list: 192.0.2.23\n")
        complete = P.collect_security(
            FakeRunner(available=["fail2ban-client", "systemctl"], responses=dict(
                {"fail2ban-client": fb},
                **self.sys_responses(("loaded", "active"), ("not-found", "inactive")))),
            {"singbox_ledger": False}, NOW, paths)
        self.assertEqual(complete["status"], "complete")
        self.assertEqual(complete["firewall"], "active")
        self.assertEqual(complete["firewall_source"], "ufw-service")
        self.assertEqual(complete["sources"][0]["name"], "fail2ban:sshd")
        self.assertRegex(complete["observed_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

        # Complete + unreadable UFW -> partial.
        import builtins
        real_open = builtins.open
        v4 = self.mkfile("ufw3/user.rules", "-A ufw-user-input -s 192.0.2.9 -j DROP\n")
        paths["ufw_user_rules"] = v4
        paths["ufw_user6_rules"] = self.path("n2")
        def fake_open(path, *a, **k):
            if path == v4:
                raise PermissionError("denied")
            return real_open(path, *a, **k)
        builtins.open = fake_open
        try:
            partial = P.collect_security(
                FakeRunner(available=["fail2ban-client"], responses={"fail2ban-client": fb}),
                {"singbox_ledger": False}, NOW, paths)
        finally:
            builtins.open = real_open
        self.assertEqual(partial["status"], "partial")
        self.assertIn("unknown", [s["status"] for s in partial["sources"]])

        # All unknown -> unknown.
        r_unk = FakeRunner(available=["fail2ban-client"], responses={"fail2ban-client": (255, "err")})
        paths["ufw_user_rules"] = self.path("n1")
        paths["ufw_user6_rules"] = self.path("n2")
        unk = P.collect_security(r_unk, {"singbox_ledger": False}, NOW, paths)
        self.assertEqual(unk["status"], "unknown")
        self.assertEqual(unk["sources"][0]["status"], "unknown")

    def test_security_16k_bound_preserves_counts(self):
        sources = []
        for i in range(32):
            ips = ["2001:db8:%x::%x" % (i, j + 1) for j in range(512)]
            sources.append({"name": "fail2ban:jail%d" % i, "status": "complete",
                            "count": 512, "ips": ips})
        obj = {
            "observed_at": "2026-12-25T12:00:00Z", "status": "complete",
            "firewall": "active", "firewall_source": "ufw-service",
            "ssh": dict((k, 1) for k in P.SSH_SECURITY_FIELDS),
            "sources": sources,
        }
        data = P.fit_security(obj)
        self.assertLessEqual(len(data), P.SECURITY_LIMIT)
        parsed = json.loads(data.decode())
        self.assertEqual(parsed["status"], "partial")
        self.assertEqual(len(parsed["sources"]), 32)
        for s in parsed["sources"]:
            self.assertEqual(s["count"], 512)
            self.assertEqual(s["ips"], [])
            self.assertEqual(s["status"], "partial")
        self.assertEqual(parsed["ssh"]["failed_24h"], 1)

    def test_security_run_mode_writes_only_security_json(self):
        out_dir = self.path("run-sec")
        os.makedirs(out_dir)
        with open(os.path.join(out_dir, "fast.json"), "w") as f:
            f.write('{"keep":1}')
        paths = dict(P.DEFAULT_PATHS)
        paths.update({"ufw_user_rules": self.path("n1"), "ufw_user6_rules": self.path("n2"),
                      "singbox_ledger": self.path("n3")})
        def fb(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (0, "Currently banned: 1\nBanned IP list: 192.0.2.23\n")
        r = FakeRunner(available=["fail2ban-client"], responses={"fail2ban-client": fb})
        obj = P.run_mode("security", {"singbox_ledger": False}, out_dir, runner=r,
                         now_dt=NOW, paths=paths, secure=False)
        self.assertEqual(obj["status"], "complete")
        with open(os.path.join(out_dir, "security.json")) as f:
            saved = json.load(f)
        self.assertEqual(saved["sources"][0]["ips"], ["192.0.2.23"])
        with open(os.path.join(out_dir, "fast.json")) as f:
            self.assertEqual(f.read(), '{"keep":1}')
        self.assertFalse(os.path.exists(os.path.join(out_dir, "daily.json")))

    def test_security_config_and_units(self):
        cfg_path = self.mkfile("patrol-sec.json", json.dumps({"singbox_ledger": True}))
        self.assertTrue(P.load_config(cfg_path)["singbox_ledger"])
        cfg2 = P.load_config(self.mkfile("patrol-sec2.json", json.dumps({"singbox_ledger": "/tmp/x"})))
        self.assertFalse(cfg2["singbox_ledger"])
        self.assertEqual(P.parse_args(["security"]).mode, "security")

        def read(name):
            with open(os.path.join(PATROL_DIR, name)) as f:
                return f.read()
        svc = read("helios-patrol-security.service")
        timer = read("helios-patrol-security.timer")
        self.assertIn("Type=oneshot", svc)
        self.assertIn("User=root", svc)
        self.assertIn("helios-patrol.py security", svc)
        self.assertIn("--out-dir /run/helios", svc)
        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_NETLINK", svc)
        self.assertNotIn("CAP_NET_ADMIN", svc)
        self.assertNotIn("RuntimeDirectory", svc)
        self.assertNotIn("ExecStopPost", svc)
        self.assertIn("OnUnitActiveSec=5min", timer)
        self.assertIn("Unit=helios-patrol-security.service", timer)

    def test_fail2ban_currently_banned_validation(self):
        # Currently banned missing -> unknown, never complete.
        def fb_missing(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (0, "`- Banned IP list: 192.0.2.23\n")
        src = P.collect_fail2ban_sources(FakeRunner(available=["fail2ban-client"],
                                                    responses={"fail2ban-client": fb_missing}))[0]
        self.assertEqual(src["status"], "unknown")
        self.assertIsNone(src["count"])

        # Mismatch (says 2, parsed dedup 1) -> partial, never complete.
        def fb_mismatch(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (0, "`- Currently banned: 2\n`- Banned IP list: 192.0.2.23\n")
        src2 = P.collect_fail2ban_sources(FakeRunner(available=["fail2ban-client"],
                                                     responses={"fail2ban-client": fb_mismatch}))[0]
        self.assertEqual(src2["status"], "partial")
        self.assertEqual(src2["count"], 1)

        # Zero banned and no list line is a confirmed empty complete source.
        def fb_zero(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (0, "`- Currently banned: 0\n`- Banned IP list:\n")
        src3 = P.collect_fail2ban_sources(FakeRunner(available=["fail2ban-client"],
                                                     responses={"fail2ban-client": fb_zero}))[0]
        self.assertEqual(src3["status"], "complete")
        self.assertEqual(src3["count"], 0)
        self.assertEqual(src3["ips"], [])

        def fb_zero_nolist(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (0, "`- Currently banned: 0\n")
        src4 = P.collect_fail2ban_sources(FakeRunner(available=["fail2ban-client"],
                                                     responses={"fail2ban-client": fb_zero_nolist}))[0]
        self.assertEqual(src4["status"], "complete")
        self.assertEqual(src4["count"], 0)

        # Non-zero banned without list -> unknown.
        def fb_nonzero_nolist(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (0, "`- Currently banned: 3\n")
        src5 = P.collect_fail2ban_sources(FakeRunner(available=["fail2ban-client"],
                                                     responses={"fail2ban-client": fb_nonzero_nolist}))[0]
        self.assertEqual(src5["status"], "unknown")

    def test_security_file_truncation_is_unknown(self):
        old_limit = P.SECURITY_FILE_MAX
        try:
            P.SECURITY_FILE_MAX = 32
            ufw = self.mkfile("ufw4/user.rules",
                              "-A ufw-user-input -s 192.0.2.23 -j DROP\n" + "#" * 64 + "\n")
            paths = dict(P.DEFAULT_PATHS)
            paths.update({"ufw_user_rules": ufw, "ufw_user6_rules": self.path("none")})
            src = P.collect_ufw_config_source(paths, ufw_active=True)
            self.assertEqual(src["status"], "unknown")
            self.assertIsNone(src["count"])
            self.assertEqual(src["ips"], [])

            ledger = self.mkfile("ledger-trunc", "192.0.2.23\n" + "#" * 64 + "\n")
            paths["singbox_ledger"] = ledger
            src2 = P.collect_singbox_source(paths)
            self.assertEqual(src2["status"], "unknown")
            self.assertIsNone(src2["count"])
            self.assertEqual(src2["ips"], [])
        finally:
            P.SECURITY_FILE_MAX = old_limit

    def test_ufw_inactive_or_unknown_does_not_publish_config_bans(self):
        v4 = self.mkfile("ufw5/user.rules", "-A ufw-user-input -s 192.0.2.23 -j DROP\n")
        paths = dict(P.DEFAULT_PATHS)
        paths.update({"ufw_user_rules": v4, "ufw_user6_rules": self.path("none")})
        # Direct helper with explicit inactive flag.
        src = P.collect_ufw_config_source(paths, ufw_active=False)
        self.assertEqual(src["status"], "unknown")
        self.assertIsNone(src["count"])
        self.assertEqual(src["ips"], [])

        # Service inactive: no historical config IP, not complete empty.
        r_inactive = FakeRunner(available=["systemctl"], responses=self.sys_responses(
            ("loaded", "inactive"), ("not-found", "inactive")))
        obj = P.collect_security(r_inactive, {"singbox_ledger": False}, NOW, paths)
        self.assertEqual(obj["firewall"], "inactive")
        self.assertEqual(obj["firewall_source"], "ufw-service")
        self.assertEqual(obj["status"], "unknown")
        self.assertEqual(obj["sources"], [{"name": "ufw-config", "status": "unknown",
                                           "count": None, "ips": []}])
        self.assertNotIn("192.0.2.23", P.dumps_compact(obj).decode())

        # Service state unknown (no systemctl): same conservative behavior.
        r_unknown = FakeRunner(available=[])
        obj2 = P.collect_security(r_unknown, {"singbox_ledger": False}, NOW, paths)
        self.assertEqual(obj2["status"], "unknown")
        self.assertNotIn("192.0.2.23", P.dumps_compact(obj2).decode())

        # Active UFW + readable zero-deny config is a confirmed empty complete.
        empty = self.mkfile("ufw6/user.rules", "# no denies\n-A ufw-user-input -s 192.0.2.1 -j ACCEPT\n")
        paths["ufw_user_rules"] = empty
        r_active = FakeRunner(available=["systemctl"], responses=self.sys_responses(
            ("loaded", "active"), ("not-found", "inactive")))
        obj3 = P.collect_security(r_active, {"singbox_ledger": False}, NOW, paths)
        self.assertEqual(obj3["status"], "complete")
        self.assertEqual(obj3["sources"][0]["status"], "complete")
        self.assertEqual(obj3["sources"][0]["count"], 0)
        self.assertEqual(obj3["sources"][0]["ips"], [])

        # Fail2ban complete but empty with unknown firewall service must not
        # be reported as a complete empty list.
        paths_no_ufw = dict(P.DEFAULT_PATHS)
        paths_no_ufw.update({"ufw_user_rules": self.path("n1"),
                             "ufw_user6_rules": self.path("n2"),
                             "singbox_ledger": self.path("n3")})
        def fb_zero(args):
            if args == ["status"]:
                return (0, "Jail list: sshd\n")
            return (0, "`- Currently banned: 0\n`- Banned IP list:\n")
        obj4 = P.collect_security(
            FakeRunner(available=["fail2ban-client"], responses={"fail2ban-client": fb_zero}),
            {"singbox_ledger": False}, NOW, paths_no_ufw)
        self.assertEqual(obj4["firewall"], "unknown")
        self.assertEqual(obj4["status"], "partial")

        # UFW config ENABLED=no: even if the unit shows active, do not publish
        # historical config denies as current.
        paths_no = dict(P.DEFAULT_PATHS)
        paths_no.update({"ufw_user_rules": v4, "ufw_user6_rules": self.path("none"),
                         "ufw_conf": self.mkfile("ufw-off.conf", "ENABLED=no\n")})
        r_active2 = FakeRunner(available=["systemctl"], responses=self.sys_responses(
            ("loaded", "active"), ("not-found", "inactive")))
        obj5 = P.collect_security(r_active2, {"singbox_ledger": False}, NOW, paths_no)
        self.assertEqual(obj5["sources"], [{"name": "ufw-config", "status": "unknown",
                                            "count": None, "ips": []}])
        self.assertNotIn("192.0.2.23", P.dumps_compact(obj5).decode())

    def test_parse_ip_literal_rules(self):
        self.assertEqual(P.parse_ip_literal("192.0.2.23"), "192.0.2.23")
        self.assertEqual(P.parse_ip_literal("2001:DB8::1"), "2001:db8::1")
        self.assertIsNone(P.parse_ip_literal("192.0.2.0/24"))
        self.assertIsNone(P.parse_ip_literal("2001:db8::/64"))
        self.assertIsNone(P.parse_ip_literal("fe80::1%eth0"))
        self.assertIsNone(P.parse_ip_literal("[2001:db8::1]"))
        self.assertIsNone(P.parse_ip_literal("192.0.2.1 "))
        self.assertIsNone(P.parse_ip_literal("any"))
        self.assertEqual(P.parse_ip_literal("192.0.2.1/32", allow_cidr_host=True), "192.0.2.1")
        self.assertIsNone(P.parse_ip_literal("192.0.2.1/24", allow_cidr_host=True))


class UnitsAndDocsTests(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(PATROL_DIR, name), "r") as f:
            return f.read()

    def test_units_are_fixed_and_offline(self):
        for name in ("helios-patrol-fast.service", "helios-patrol-daily.service"):
            text = self.read(name)
            self.assertIn("Type=oneshot", text)
            self.assertIn("User=root", text)
            self.assertIn("Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin", text)
            self.assertIn("RestrictAddressFamilies=AF_UNIX AF_NETLINK", text)
            self.assertNotIn("AF_INET", text)
            self.assertIn("NoNewPrivileges=yes", text)
            self.assertIn("helios-patrol.py", text)
            self.assertIn("--out-dir /run/helios", text)
        fast = self.read("helios-patrol-fast.service")
        daily = self.read("helios-patrol-daily.service")
        self.assertIn("helios-patrol.py fast", fast)
        self.assertIn("helios-patrol.py daily", daily)
        self.assertIn("--max-seconds 45", fast)
        self.assertIn("--max-seconds 90", daily)

    def test_timers_schedule(self):
        fast = self.read("helios-patrol-fast.timer")
        daily = self.read("helios-patrol-daily.timer")
        self.assertIn("OnUnitActiveSec=60s", fast)
        self.assertIn("Unit=helios-patrol-fast.service", fast)
        self.assertIn("OnUnitActiveSec=1h", daily)
        self.assertIn("Unit=helios-patrol-daily.service", daily)

    def test_units_no_runtime_directory_no_cap_net_admin(self):
        for name in ("helios-patrol-fast.service", "helios-patrol-daily.service"):
            text = self.read(name)
            self.assertNotIn("RuntimeDirectory", text)
            self.assertNotIn("ExecStopPost", text)
            self.assertNotIn("CAP_NET_ADMIN", text)
            self.assertNotIn("rm ", text)

    def test_example_config_valid(self):
        cfg = P.load_config(os.path.join(PATROL_DIR, "patrol.example.json"))
        self.assertEqual(cfg["services"], ["ssh.service", "cron.service"])
        self.assertEqual(cfg["cert_paths"], ["/etc/ssl/certs/example.pem"])
        self.assertEqual(cfg["backup_paths"], ["/var/backups"])
        self.assertEqual(cfg["index_stale_hours"], 4320.0)
        self.assertEqual(cfg["repo_stale_hours"], 4320.0)

    def test_script_no_shell_and_no_network_code(self):
        with open(SCRIPT, "r") as f:
            src = f.read()
        self.assertNotIn("shell=True", src)
        self.assertNotIn("import urllib", src)
        self.assertNotIn("import socket", src)
        self.assertNotIn("import http", src)
        self.assertNotIn("import requests", src)
        self.assertNotIn("AF_INET", src)
        self.assertIn("ALLOWED_COMMANDS", src)
        self.assertIn("FAST_LIMIT = 24 * 1024", src)
        self.assertIn("DAILY_LIMIT = 20 * 1024", src)


if __name__ == "__main__":
    unittest.main()
