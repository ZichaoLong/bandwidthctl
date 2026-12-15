"""Shape only redirected traffic. Leave the physical root queue untouched."""

import hashlib
import json
import re

from .common import run

DEV = {"upload": "bwctl-up", "download": "bwctl-down"}
DYNAMIC = (100, 101, 120, 121)


def batch(lines):
    if lines:
        run("tc", "-batch", "-", stdin="\n".join(lines) + "\n", timeout=20)


def qdiscs(dev):
    return json.loads(run("tc", "-j", "-s", "qdisc", "show", "dev", dev).stdout)


def filters(dev, *parent):
    rows = json.loads(run("tc", "-j", "filter", "show", "dev", dev, *parent).stdout)
    return [r for r in rows if "options" in r or r.get("kind") != "flower"]


def minor(slot):
    return "20" if not slot else f"{0x200 + slot:x}"


def classes(cfg, side, caps):
    total = cfg[side + "_mbps"] * 1000
    reserved = cfg["login_mbps"] * 1000
    share = (total - reserved) // cfg["slots"]
    result = {"1": (total, total, None, None), "10": (reserved, reserved, 0, 1514)}
    for slot in range(cfg["slots"]):
        ceiling = caps.get(slot, {}).get(side, total // 1000) * 1000
        result[minor(slot)] = (min(share, ceiling), ceiling, 1, 65536)
    return result


def class_cmd(side, key, spec, op):
    rate, ceil, priority, quantum = spec
    parent = "" if key == "1" else "1"
    prio = "" if priority is None else f"prio {priority} quantum {quantum}"
    return (
        f"class {op} dev {DEV[side]} parent 1:{parent} classid 1:{key} htb "
        f"rate {rate}kbit ceil {ceil}kbit {prio} burst 16k cburst 16k"
    )


def leaf(cfg, side, key):
    profile = "upload" if key == "10" else side
    limit = 2048 if profile == "download" else 1024
    return limit, cfg[profile + "_target_ms"], cfg[profile + "_interval_ms"]


def leaf_cmd(cfg, side, key, op):
    limit, target, interval = leaf(cfg, side, key)
    return (
        f"qdisc {op} dev {DEV[side]} parent 1:{key} handle {key}: fq_codel "
        f"limit {limit} target {target}ms interval {interval}ms ecn"
    )


def login_rules(cfg, side):
    field = "dst_port" if side == "download" else "src_port"
    for family, pref in (("ip", 200), ("ipv6", 201)):
        for idx, port in enumerate(cfg["ssh_ports"], 1):
            yield family, pref, idx, {"ip_proto": "tcp", field: port}, "10"


def flow_rule(key, handle, slot, side):
    proto, local_ip, local_port, peer_ip, peer_port = key
    incoming = side == "download"
    family = "ipv6" if ":" in local_ip else "ip"
    pref = (100 if peer_ip else 120) + (family == "ipv6")
    if not peer_ip:
        fields = {"ip_proto": "udp", "dst_port" if incoming else "src_port": local_port}
    else:
        s, sp, d, dp = (
            (peer_ip, peer_port, local_ip, local_port)
            if incoming
            else (local_ip, local_port, peer_ip, peer_port)
        )
        fields = dict(src_ip=s, dst_ip=d, ip_proto=proto, src_port=sp, dst_port=dp)
    return family, pref, handle, fields, minor(slot)


def rule_cmd(side, rule, delete=False):
    family, pref, number, fields, target = rule
    op = "del" if delete else "replace"
    cmd = (
        f"filter {op} dev {DEV[side]} parent 1: protocol {family} pref {pref} "
        f"handle 0x{number:x} flower"
    )
    if not delete:
        cmd += (
            " skip_hw " + " ".join(f"{k} {v}" for k, v in fields.items()) + " classid 1:" + target
        )
    return cmd


def change_caps(cfg, old, new):
    cmds = []
    for side in DEV:
        expected = classes(cfg, side, new)
        for key, spec in classes(cfg, side, old).items():
            if expected[key] != spec:
                cmds.append(class_cmd(side, key, expected[key], "change"))
    batch(cmds)


class FlowTable:
    def __init__(self, maximum):
        self.live = {}
        self.free = list(range(maximum, 0, -1))

    def update(self, flows):
        cmds = []
        for key in self.live.keys() - flows.keys():
            number, slot = self.live.pop(key)
            cmds.extend(rule_cmd(s, flow_rule(key, number, slot, s), True) for s in DEV)
            self.free.append(number)
        for key, slot in flows.items():
            previous = self.live.get(key)
            if previous and previous[1] == slot:
                continue
            number = previous[0] if previous else self.free.pop()
            cmds.extend(rule_cmd(s, flow_rule(key, number, slot, s)) for s in DEV)
            self.live[key] = (number, slot)
        batch(cmds)
        return bool(cmds)

    def expected(self, side):
        for key, (number, slot) in self.live.items():
            yield flow_rule(key, number, slot, side)


def parse_classes(text):
    def field(name, pattern):
        match = re.search(r"\b" + name + " " + pattern + r"\b", line)
        return int(match[1]) if match else None

    def rate(name):
        match = re.search(r"\b" + name + r" ([0-9.]+)([KMG]?)bit\b", line)
        if not match:
            raise RuntimeError("unsupported tc rate output")
        return round(float(match[1]) * {"": 0.001, "K": 1, "M": 1000, "G": 1000000}[match[2]])

    result = {}
    for line in text.splitlines():
        if not line.startswith("class ") or line.startswith("class fq_codel "):
            continue
        match = re.match(r"class htb 1:([a-f0-9]+) (root|parent 1:1)\b", line)
        if not match or (match[1] == "1") != (match[2] == "root"):
            raise RuntimeError("unexpected IFB class hierarchy")
        result[match[1]] = (
            rate("rate"),
            rate("ceil"),
            field("prio", r"(\d+)"),
            field("quantum", r"(\d+)"),
        )
    return result


def fingerprint(rows):
    return hashlib.sha256(json.dumps(sorted(rows), sort_keys=True).encode()).hexdigest()


def inspect_rule(row):
    opt = row["options"]
    if (
        row["kind"] != "flower"
        or row.get("chain", 0)
        or not opt.get("skip_hw")
        or opt.get("actions")
        or not opt.get("classid", "").startswith("1:")
    ):
        raise RuntimeError("foreign IFB filter")
    keys = opt["keys"].copy()
    keys.pop("eth_type", None)
    return row["protocol"], row["pref"], opt["handle"], keys, opt["classid"][2:]


def verify_side(cfg, side, caps, table=None, digest=None, repair=False):
    """Compare real kernel state with desired rules. IFBs are exclusively leased."""
    dev = DEV[side]
    queues = qdiscs(dev)
    root = next((q for q in queues if q.get("root")), {})
    cmds = []
    if root.get("handle", "0:") == "0:" and root.get("kind") in (
        None,
        "noqueue",
        "fq",
        "fq_codel",
        "pfifo_fast",
        "pfifo",
    ):
        cmds.append(f"qdisc add dev {dev} root handle 1: htb default 20")
        actual, leaves, rows = {}, {}, []
    else:
        if root.get("kind") != "htb" or root.get("handle") != "1:":
            raise RuntimeError(f"foreign root on {dev}")
        if int(str(root["options"]["default"]), 0) != 0x20:
            cmds.append(f"qdisc change dev {dev} root handle 1: htb default 20")
        actual = parse_classes(run("tc", "-d", "class", "show", "dev", dev).stdout)
        leaves = {
            q["handle"].rstrip(":"): q for q in queues if not q.get("root") and q["handle"] != "0:"
        }
        rows = filters(dev, "parent", "1:")
    wanted = classes(cfg, side, caps)
    if actual.keys() - wanted.keys() or leaves.keys() - (wanted.keys() - {"1"}):
        raise RuntimeError(f"foreign queue or class on {dev}")
    for key, spec in wanted.items():
        if actual.get(key) != spec:
            cmds.append(class_cmd(side, key, spec, "change" if key in actual else "add"))
        if key == "1":
            continue
        if key not in leaves:
            cmds.append(leaf_cmd(cfg, side, key, "add"))
            continue
        q = leaves[key]
        if q["kind"] != "fq_codel" or q["parent"] != "1:" + key:
            raise RuntimeError(f"foreign leaf on {dev}")
        opt = q["options"]
        limit, target, interval = leaf(cfg, side, key)
        if (
            opt["limit"] != limit
            or not opt.get("ecn")
            or abs(opt["target"] - target * 1000) > 2
            or abs(opt["interval"] - interval * 1000) > 2
        ):
            cmds.append(leaf_cmd(cfg, side, key, "change"))
    expected = list(login_rules(cfg, side))
    if table is not None:
        expected.extend(table.expected(side))
    indexed = {(r[1], r[2]): r for r in expected}
    active = {}
    for row in rows:
        rule = inspect_rule(row)
        _, pref, num, _, _ = rule
        if (pref not in DYNAMIC and (pref, num) not in indexed) or not 1 <= num <= max(
            64, cfg["max_flows"]
        ):
            raise RuntimeError(f"unrecognized filter on {dev}")
        active[pref, num] = rule
    for ident, rule in indexed.items():
        if active.get(ident) != rule:
            cmds.append(rule_cmd(side, rule))
    if digest is not None:
        if fingerprint(active.values()) != digest:
            raise RuntimeError(f"{dev} classification differs from live snapshot")
    else:
        for ident in active.keys() - indexed.keys():
            cmds.append(rule_cmd(side, active[ident], True))
    if cmds:
        if not repair:
            raise RuntimeError(f"{dev}: queue or filter drift ({len(cmds)} changes required)")
        batch(cmds)
        verify_side(cfg, side, caps, table)
    return len(cmds)


def counters(cfg):
    data = {}
    for side, dev in DEV.items():
        rows = qdiscs(dev)
        data[side] = {q["handle"].rstrip(":"): q.get("bytes", 0) for q in rows}
        data[side]["drops"] = sum(q.get("drops", 0) for q in rows if q.get("root"))
        with open("/proc/net/dev") as src:
            fields = next(
                line.split(":", 1)[1].split()
                for line in src
                if line.strip().startswith(cfg["interface"] + ":")
            )
            data[side]["nic"] = int(fields[8 if side == "upload" else 0])
    return data
