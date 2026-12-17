import argparse
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from bandwidthctl import cli, common, config, identity, link, queues, service  # noqa: E402

TEXT = 'interface="eth0"\nupload_mbps=24\ndownload_mbps=40\n'
CFG = config.parse(TEXT)


class Policy(unittest.TestCase):
    def test_optional_socket_cgroup_diagnostics(self):
        record = "0 0 192.0.2.1:42 192.0.2.2:53 uid:124 ino:12 cgroup:unreachable:ae"
        for msg in ("Failed to find cgroup2 mount", "Failed to open cgroup2 by ID"):
            result = subprocess.CompletedProcess([], 0, record, msg + "\n" + msg)
            with patch.object(identity, "run", return_value=result):
                self.assertEqual(identity.query("ss", "-HuenOa"), record)
                with self.assertRaises(RuntimeError):
                    identity.query("ip", "-j")
                result.stderr += "\nCannot open netlink socket"
                with self.assertRaises(RuntimeError):
                    identity.query("ss", "-HtenO")

    def test_config(self):
        for bad in [
            "bad=2",
            'bypass=["0.0.0.0/0"]',
            "login_mbps=24",
            "uid_min=true",
            'groups=["A","A"]',
            "ssh_ports=[]",
            "slots=1",
            "slots=8.0",
            "ssh_ports=[0]",
            'bypass=["192.0.2.1/24"]',
            "slots=8\nslots=8",
            "upload_target_ms=151",
            'registry_file="relative"',
            "login_mbps=3;bad",
            'registry_file="/a"\nsubuid_file=""',
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                config.parse(TEXT + bad)
        with self.assertRaises(ValueError):
            config.parse(TEXT.replace("eth0", "foo bar"))
        self.assertEqual(config.parse(TEXT + 'groups=["group#1"] # yes')["groups"], ["group#1"])
        config.parse((ROOT / "config/config.toml").read_text())

    def test_duration(self):
        self.assertEqual(cli.duration("2h"), 7200)
        self.assertEqual(cli.duration("30m"), 1800)
        self.assertEqual(cli.duration("45"), 45)
        for word in ("2.5", "bad", "-1", "1week"):
            with self.assertRaises(argparse.ArgumentTypeError):
                cli.duration(word)

    def test_topology(self):
        up = queues.classes(CFG, "upload", {3: {"upload": 7, "download": 10}})
        self.assertEqual(up["203"][1], 7000)
        self.assertEqual(up["201"], up["20"])
        self.assertEqual(up["202"], up["20"])
        self.assertEqual(up["10"], (2000, 2000, 0, 1514))
        self.assertEqual(up["1"][:2], (24000, 24000))
        self.assertLessEqual(sum(v[0] for k, v in up.items() if k != "1"), 24000)
        self.assertEqual(queues.leaf(CFG, "download", "202"), (2048, 150, 500))
        self.assertEqual(queues.leaf(CFG, "download", "10"), (1024, 20, 150))
        self.assertEqual(queues.leaf(CFG, "upload", "20"), (1024, 20, 150))

    def test_link_directions(self):
        cfg = config.parse(TEXT + 'bypass=["192.0.2.1/32"]')
        for side in config.SIDES:
            rules = list(link.redirect_rules({"cfg": cfg, "token": "123456"}, side))
            field = "src_ip" if side == "download" else "dst_ip"
            self.assertIn(field + " 192.0.2.1 action pass", rules[-3][1][1])
            self.assertIn("redirect dev " + queues.DEV[side], rules[-2][1][1])
            self.assertIn(field + " 2000::/3", rules[-1][1][1])
        self.assertIsNone(link.redirect_match({"kind": "bpf"}))

    def test_mapping(self):
        f = ("tcp", "10.1.1.1", 22, "192.0.2.1", 5444)
        self.assertEqual(queues.flow_rule(f, 1, 1, "upload")[3]["dst_port"], 5444)
        self.assertEqual(queues.flow_rule(f, 1, 1, "download")[3]["dst_port"], 22)
        table = queues.FlowTable(8)
        with patch.object(queues, "batch") as batch:
            for i in range(250):
                table.update({("udp", "::", i * 8 + j, "", 0): 3 for j in range(1, 9)})
                self.assertEqual(len(table.live), 8)
            table.update({})
            self.assertEqual(set(table.free), set(range(1, 9)))
            self.assertEqual(len(batch.call_args.args[0]), 16)

    def test_live_tc(self):
        sample = """class htb 1:202 parent 1:1 leaf 202: prio 1 quantum 65536 rate 562Kbit ceil 38Mbit
class htb 1:1 root rate 1Gbit ceil 1Gbit
class fq_codel 201:11b parent 201:
"""
        a = queues.parse_classes(sample)
        self.assertEqual(a["202"], (562, 38000, 1, 65536))
        self.assertEqual(a["1"], (1000000, 1000000, None, None))
        with self.assertRaises(RuntimeError):
            queues.parse_classes(sample.replace("parent 1:1", "parent 1:3"))

    def test_caps(self):
        names = {12: "alice", 13: "bob", 14: "eve"}
        caps = {
            "12": {"name": "alice", "until": 50, "download": 12},
            "13": {"name": "bob", "until": 30},
            "14": {"name": "former", "until": 90},
        }
        valid = service.valid_caps(caps, names, 31)
        self.assertEqual(list(valid), [12])
        self.assertEqual(service.by_slot(valid, {12: 5}), {5: caps["12"]})

    def test_expiry_and_staleness(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            self.assertEqual(service.status(base)["phase"], "inactive")
            common.save(base / "status.json", dict(phase="active", updated_mono=-20), True)
            self.assertEqual(service.status(base)["phase"], "stale")
            self.assertEqual((base / "status.json").stat().st_mode & 0o777, 0o644)

    def test_sustained(self):
        alerts = service.Alerts()
        rows = [dict(kind="unknown", upload=10, download=0)]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(alerts.update(CFG, 0, rows, {}, None))
            self.assertIn("unknown-traffic", alerts.update(CFG, 30, rows, {}, None))
            alerts.update(CFG, 31, rows, {}, None)
            rows[0]["upload"] = 0
            self.assertFalse(alerts.update(CFG, 33, rows, {}, None))
        self.assertEqual(
            out.getvalue().splitlines(), ["warning unknown-traffic", "recovered unknown-traffic"]
        )

    def test_status(self):
        speeds = service.rates(
            {"upload": {"202": 100}}, {"upload": {"202": 1000100}, "download": {}}, 1
        )
        slots = {-1: 0, 123: 2}
        rows = service.table_rows(
            {123: "alice"}, slots, {}, {123: {"until": 65, "download": 2}}, speeds, slots, 5
        )
        self.assertEqual(rows[0]["upload"], 8)
        self.assertEqual(rows[0]["expires_in"], 60)
        data = dict(
            accounts=rows,
            phase="active",
            upload={"queue": 8, "nic": 12, "limit": 20},
            download={"queue": 0, "nic": 0, "limit": 20},
            login_mbps=2,
            repairs=0,
            alerts=[],
        )
        for width in (50, 80, 120):
            result = cli.render(data, width)
            self.assertIn("alice", result)
            self.assertIn("2/-", result)
            self.assertLessEqual(max(map(len, result.splitlines())), width)


class Identity(unittest.TestCase):
    def test_groups_and_recycling(self):
        names = {0: "root", 1000: "one", 1001: "two", 1002: "three"}
        slots = identity.allocate(names, {}, 4)
        self.assertEqual(slots, {-1: 0, 0: 1, 1000: 2, 1001: 3})
        del names[1000]
        self.assertEqual(identity.allocate(names, slots, 4), {-1: 0, 0: 1, 1002: 2, 1001: 3})

    def test_subuid(self):
        names = {"alice": 1010}
        good = "alice:50000:50"
        ledger = {"accounts": {"alice": {"uid": 1010, "subuid": [[50000, 50]]}}}
        index = identity.IdentityMap(names, good, ledger)
        self.assertEqual(index.owner(50049), 1010)
        self.assertEqual(index.owner(50050), 50050)
        self.assertEqual(index.owner(None), None)
        for bad in (good + "\nalice:50020:60", "alice:1010:10", "notfound:40000:20"):
            self.assertTrue(identity.IdentityMap(names, bad).errors)
        self.assertTrue(identity.IdentityMap(names, "", ledger).errors)

    def test_authentication(self):
        self.assertEqual(
            identity.user_scopes("1:name=systemd:/user.slice/user-2020.slice/session.scope"), {2020}
        )
        self.assertEqual(identity.user_scopes("0::/user.slice/user-1010.slice"), {1010})
        self.assertFalse(identity.user_scopes("0::/system.slice/user-1010.slice"))
        self.assertEqual(identity.owner(0, 123, [], None), 0)
        self.assertIsNone(identity.owner(0, 22, [], None))

        def resolve(pid):
            return dict(uid=0, scopes={pid} if pid > 0 else set(), loginuid=pid)

        self.assertIsNone(identity.owner(0, 22, [10, 20], resolve))
        self.assertIsNone(identity.owner(0, 22, [-1], resolve))
        self.assertEqual(identity.owner(0, 22, [0], resolve), 0)
        self.assertEqual(identity.owner(0, 22, [10], resolve), 10)

    def test_closing_socket(self):
        def query(*args):
            if args[0] == "ip":
                return "[]"
            if "uen" in args[1]:
                return ""
            return "FIN-WAIT-1 0 1234 10.1.1.1:8080 192.0.2.22:8000"

        previous = {("tcp", "10.1.1.1", 8080, "192.0.2.22", 8000): 2}
        with (
            patch.object(identity, "query", query),
            patch.object(identity, "ssh_socket_pids", return_value={}),
            patch.object(identity, "external", return_value=True),
        ):
            args = (CFG, {42: 2}, identity.IdentityMap({}, ""))
            self.assertEqual(identity.scan(*args, previous)[0], previous)
            self.assertEqual(identity.scan(*args)[0], {})

    def test_scan(self):
        cfg = dict(CFG, max_flows=2)

        def query(*args):
            if args[0] == "ip":
                return "[]"
            if "udp" in args[1] or "uen" in args[1]:
                return "UNCONN 0 0 *:4000 *:* uid:42\nUNCONN 0 0 *:4000 *:* uid:43"
            return "\n".join(
                f"0 0 10.1.1.1:{port} 192.0.2.22:8000 uid:42" for port in (22, 1000, 1001)
            )

        with (
            patch.object(identity, "query", query),
            patch.object(identity, "ssh_socket_pids", return_value={}),
            patch.object(identity, "external", return_value=True),
        ):
            flows, stats = identity.scan(cfg, {42: 2, 43: 3}, identity.IdentityMap({}, ""))
        self.assertEqual(stats["overflow"], 1)
        self.assertEqual(stats["ssh"], {2: 1})
        self.assertEqual(len(flows), 2)
        self.assertTrue(all(k[0] == "tcp" for k in flows))
        self.assertEqual(str(identity.endpoint("[::ffff:192.0.2.22]:10")[0]), "192.0.2.22")


class Packaging(unittest.TestCase):
    def test_self_removal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(
                [ROOT / "install.sh", "install", "--destdir", root], check=True, capture_output=True
            )
            installed = root / "opt/bandwidthctl"
            rt = root / "run/bandwidthctl/private"
            rt.mkdir(parents=True)
            (rt / "daemon.lock").touch()
            subprocess.run(
                [installed / "install.sh", "uninstall", "--destdir", root, "--purge"],
                cwd=installed,
                check=True,
                capture_output=True,
            )
            self.assertFalse(installed.exists())
            self.assertFalse(rt.parent.exists())
            self.assertFalse((root / "etc/bandwidthctl/config.toml").exists())

    def test_packaging_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def call(*args):
                return subprocess.run(
                    [ROOT / "install.sh", *args, "--destdir", root], capture_output=True, check=True
                )

            call("install")
            runtime = root / "opt/bandwidthctl/src/bandwidthctl/service.py"
            before = runtime.stat().st_ino
            call("upgrade", "--packaging-only")
            self.assertEqual(before, runtime.stat().st_ino)
            runtime.write_text("# different runtime")
            import hashlib

            manifest = root / "var/lib/bandwidthctl/installed.json"
            data = json.loads(manifest.read_text())
            data["files"][str(runtime.relative_to(root))] = hashlib.sha256(
                runtime.read_bytes()
            ).hexdigest()
            manifest.write_text(json.dumps(data))
            with self.assertRaises(subprocess.CalledProcessError):
                call("upgrade", "--packaging-only")
            self.assertEqual(runtime.read_text(), "# different runtime")

    def test_offline(self):
        with tempfile.TemporaryDirectory() as root:

            def manage(action, *args):
                return subprocess.run(
                    [ROOT / "install.sh", action, "--destdir", root, *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )

            manage("install")
            config_path = Path(root) / "etc/bandwidthctl/config.toml"
            config_path.write_text(TEXT)
            manage("upgrade")
            self.assertEqual(config_path.read_text(), TEXT)
            self.assertIn(
                "version",
                json.loads((Path(root) / "var/lib/bandwidthctl/installed.json").read_text()),
            )
            manage("uninstall")
            self.assertTrue(config_path.exists())
            self.assertFalse((Path(root) / "opt/bandwidthctl").exists())
            manage("install")
            manage("uninstall", "--purge")
            self.assertFalse(config_path.exists())
            self.assertFalse(any(p.is_file() or p.is_symlink() for p in Path(root).rglob("*")))
