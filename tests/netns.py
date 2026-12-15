"""Exercise real traffic in two ephemeral, initially empty network namespaces."""

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from bandwidthctl import config, identity, link, queues, service  # noqa: E402

if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
    sys.exit("Run under unshare -n only")
if {name for _, name in socket.if_nameindex()} != {"lo"} or not __debug__:
    sys.exit("Needs an empty network namespace and assertions enabled")

# Benchmark TEST-NET and documentation IPv6 as external only in this test.
config.RESERVED = [p for p in config.RESERVED if p not in ("192.0.2.0/24", "2001:db8::/32")]
cfg = config.parse('interface="edge"\nupload_mbps=38\ndownload_mbps=38\nssh_ports=[2222]\nslots=64')
names = {0: "root", **{55011 + i: f"test{i}" for i in range(10)}}
mapper = identity.IdentityMap({"test0": 55011}, "test0:200000:1000")
scratch = TemporaryDirectory(prefix="bandwidth-test-", dir="/run")
base = Path(scratch.name)
dev = cfg["interface"]


def run(*a):
    return subprocess.check_output(a, text=True)


p = subprocess.Popen(["unshare", "-n", "sleep", "480"], start_new_session=True)
nodes = []


def peer(*a):
    return ["nsenter", "-t", str(p.pid), "-n", *a]


def child(a):
    pr = subprocess.Popen(a, start_new_session=True)
    nodes.append(pr)
    return pr


def end(pr):
    if pr.poll() is None:
        os.killpg(pr.pid, signal.SIGTERM)
        pr.wait(3)


def must_fail(fn):
    try:
        fn()
    except RuntimeError:
        return
    raise AssertionError("conflict or drift not detected")


start = time.monotonic()
try:
    time.sleep(0.2)
    if os.readlink("/proc/%d/ns/net" % p.pid) == os.readlink("/proc/self/ns/net"):
        sys.exit("peer namespace missing")
    run("ip", "link", "add", dev, "type", "veth", "peer", "name", "sender")
    run("ip", "link", "set", "sender", "netns", str(p.pid))
    for endpoint, name, i in (([], dev, 1), (peer(), "sender", 2)):
        run(*endpoint, "ip", "link", "set", "lo", "up")
        run(*endpoint, "ip", "link", "set", name, "up")
        for addr in [f"192.0.2.{i}/24", f"10.0.0.{i}/24", f"2001:db8::{i}/64"]:
            run(
                *endpoint,
                "ip",
                "addr",
                "add",
                addr,
                "dev",
                name,
                *(["nodad"] if ":" in addr else []),
            )
    run("tc", "qdisc", "add", "dev", dev, "clsact")
    run(
        "tc",
        "filter",
        "add",
        "dev",
        dev,
        "ingress",
        "pref",
        "333",
        "matchall",
        "action",
        "pass",
    )
    must_fail(lambda: link.baseline(cfg))
    run("tc", "filter", "del", "dev", dev, "ingress", "pref", "333")
    original = link.root_signature(queues.qdiscs(dev))
    identity.roster = lambda _: (names, mapper)
    monitor = service.Monitor(base, cfg)

    def sample():
        return monitor.tick()

    sample()
    service.check(cfg, base)
    listener = child(
        peer(
            sys.executable,
            "-IB",
            "-c",
            """
import socket,threading,sys
def con(c):
    try:
        if c.recv(1)==b'R':
            b=b'x'*8192
            while True:c.sendall(b)
        else:
            while c.recv(65536):pass
    except OSError:pass
    finally:c.close()
s=socket.socket(socket.AF_INET6);s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0);s.bind(('::',8080));s.listen(128)
while True:threading.Thread(target=con,args=(s.accept()[0],),daemon=True).start()
""",
        )
    )
    time.sleep(0.2)

    def load(uid, n, side="down", host="192.0.2.2", mixed=False):
        return child(
            [
                sys.executable,
                "-IB",
                "-c",
                """
import os,socket,struct,threading,sys,time
os.setgroups([]);os.setgid(int(sys.argv[1]));os.setuid(int(sys.argv[1]))
def t():
    with socket.create_connection((sys.argv[4],8080), source_address=('',2222 if sys.argv[5]=='True' else 0)) as s:
        # End a benchmark with RST. Do not let orphaned send buffers from a
        # previous group compete with the next set of live sockets.
        s.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
        time.sleep(1)
        if sys.argv[3]=='down':
            s.sendall(b'R')
            while s.recv(65536):pass
        else:
            b=b'a'*8192
            s.sendall(b'U')
            while True:s.sendall(b)
for i in range(int(sys.argv[2])):threading.Thread(target=t,daemon=True).start()
time.sleep(240)
""",
                str(uid),
                str(n),
                side,
                host,
                str(mixed),
            ]
        )

    def measure(side, n, what, ids):
        def read():
            objs = json.loads(run("tc", "-j", "-s", "qdisc", "show", "dev", queues.DEV[side]))
            return {r["handle"]: r["bytes"] for r in objs}

        sample()
        a = read()
        t = time.monotonic()
        for i in range(n):
            time.sleep(0.95)
            sample()
        b = read()
        elapsed = time.monotonic() - t
        d = {k: round((b[k] - v) * 8e-6 / elapsed, 2) for k, v in a.items()}
        result = [d[queues.minor(i) + ":"] for i in ids]
        print(
            what,
            "s",
            round(elapsed, 2),
            "Mbit/s total",
            d["1:"],
            "accounts",
            result,
            "unknown",
            d["20:"],
            "login",
            d["10:"],
            flush=True,
        )
        service.check(cfg, base)
        return result

    # Compete with multiple flows, a simulated SSH port, and a subordinate UID.
    full = "--full" in sys.argv
    for side in ("download", "upload"):
        side_arg = "down" if side == "download" else "up"
        for count in [2, 3, 5, 10] if full else [2]:
            procs = [
                load(55011, 32 if full else 16, side_arg),
                load(200011, 1, side_arg, mixed=True)
                if side == "download"
                else load(200011, 1, side_arg),
            ]
            # A single TCP sender can be application- or ACK-limited. Keep the
            # 32:1 test, then offer enough work to keep every leaf backlogged.
            per_peer = 1 if count == 2 or "--single" in sys.argv else 4
            procs.extend(load(55011 + i, per_peer, side_arg) for i in range(1, count))
            time.sleep(0.4)
            sample()
            time.sleep(3.5)
            result = measure(
                side,
                max(10, 2 * count) if full else 6,
                f"{side} {count} UIDs (peer flows={per_peer})",
                range(2, 2 + count),
            )
            assert all(abs(n / (38 / count) - 1) < 0.10 for n in result), result
            assert abs(sum(result) - 38) < 1
            for proc in procs:
                end(proc)
            time.sleep(0.8)
            sample()
        one = load(55011, 8, side_arg, host="2001:db8::2")
        time.sleep(0.5)
        sample()
        time.sleep(2.7)
        assert abs(measure(side, 3, side + " IPv6 alone", [2])[0] - 38) < 1
        service.save(
            monitor.rt / "limits.json",
            {"55011": {"name": "test0", "until": time.monotonic() + 6, side: 12}},
        )
        sample()
        time.sleep(1)
        assert abs(measure(side, 3, side + " cap", [2])[0] - 12) < 1
        time.sleep(2.5)
        sample()
        assert not monitor.caps
        assert abs(measure(side, 3, side + " expired", [2])[0] - 38) < 1
        end(one)
        time.sleep(0.8)
    sample()
    t = time.monotonic()
    run(
        sys.executable,
        "-IB",
        "-c",
        """
import socket
with socket.create_connection(('10.0.0.2',8080),timeout=4) as s:
    s.sendall(b'U'+b'x'*16777216)
""",
    )
    elapsed = time.monotonic() - t
    print("16MiB private bypass seconds", round(elapsed, 3))
    assert elapsed < 2
    # UDP sockets, unknown versus known, graceful degradation, queue repair.
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", 4444))
    udp.sendto(b"data", ("192.0.2.2", 8081))
    connected = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    connected.connect(("2001:db8::2", 8081))
    sample()
    assert any(k[0] == "udp" and k[2] == 4444 for k in monitor.table.live)
    assert any(k[0] == "udp" and k[3] == "2001:db8::2" for k in monitor.table.live)
    service.check(cfg, base)
    one = load(55011, 2)
    two = load(56100, 1)
    time.sleep(0.4)
    sample()
    time.sleep(2)
    assert all(abs(v - 19) < 1.9 for v in measure("download", 5, "unknown vs managed", [0, 2]))
    with patch.object(identity, "scan", side_effect=RuntimeError("test")):
        for i in range(3):
            assert sample()["phase"] == "degraded"
            assert monitor.table.live
        assert sample()["phase"] == "degraded" and not monitor.table.live
        link.audit(monitor.state, {})
    sample()
    assert monitor.table.live
    end(one)
    end(two)
    udp.close()
    connected.close()
    sample()
    run("tc", "filter", "del", "dev", dev, "ingress", "pref", str(link.FIRST))
    must_fail(lambda: service.check(cfg, base))
    monitor.last_audit = 0
    sample()
    service.check(cfg, base)
    queues.change_caps(cfg, {}, {2: {"upload": 8}})
    must_fail(lambda: service.check(cfg, base))
    monitor.last_audit = 0
    sample()
    service.check(cfg, base)
    service.finish(base, True)
    link.audit(monitor.state, {})
    monitor = service.Monitor(base, cfg)
    sample()
    service.check(cfg, base)
    run(
        "tc",
        "filter",
        "add",
        "dev",
        dev,
        "ingress",
        "pref",
        "333",
        "matchall",
        "action",
        "pass",
    )
    must_fail(lambda: service.check(cfg, base))
    service.finish(base)
    assert any(r["pref"] == 333 for r in queues.filters(dev, "ingress"))
    assert any(r["kind"] == "clsact" for r in queues.qdiscs(dev))
    assert link.root_signature(queues.qdiscs(dev)) == original
    assert not set(queues.DEV.values()) & link.links().keys()
    print("PASS conflict, caps, UDP, subordinate UID, degraded, drift repair, restart and cleanup")
    print("total seconds", round(time.monotonic() - start, 1))
finally:
    for pr in reversed(nodes):
        end(pr)
    end(p)
    scratch.cleanup()
