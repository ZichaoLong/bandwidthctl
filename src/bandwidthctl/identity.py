"""Resolve kernel socket credentials, audited SSH sessions and subordinate IDs."""

import bisect
import collections
import grp
import ipaddress
import json
import os
import pwd
import re
from pathlib import Path

from .common import run
from .config import GLOBAL6, networks, trusted


def parse_ranges(text):
    result = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, start, count = line.split(":")
        start, count = int(start), int(count)
        if start < 1 or count < 1 or start + count > 4294967295:
            raise ValueError("Invalid subordinate range: " + name)
        result.append((start, start + count, name))
    result.sort()
    if any(a[1] > b[0] for a, b in zip(result, result[1:])):
        raise ValueError("Overlapping subordinate ranges")
    return result


class IdentityMap:
    def __init__(self, accounts, subuids, registry=None):
        self.accounts = accounts
        self.errors = []
        self.ranges = []
        try:
            ranges = parse_ranges(subuids)
            real = sorted(set(accounts.values()))
            if registry is not None:
                expected = sorted(
                    (start, start + count, name)
                    for name, entry in registry.get("accounts", {}).items()
                    if name in accounts
                    for start, count in entry.get("subuid", [])
                )
                if expected != ranges:
                    raise ValueError("Subordinate allocations differ from registry")
            for start, end, name in ranges:
                index = bisect.bisect_left(real, start)
                if index < len(real) and real[index] < end:
                    raise ValueError("Subordinate range overlaps a login UID")
                owner = accounts.get(name)
                if owner is None and name.isdecimal() and int(name) in real:
                    owner = int(name)
                if owner is None:
                    raise ValueError("Subordinate owner is missing: " + name)
                if registry is not None:
                    record = registry.get("accounts", {}).get(name)
                    if (
                        not record
                        or record["uid"] != owner
                        or [start, end - start] not in record.get("subuid", [])
                    ):
                        raise ValueError("Subordinate allocation differs from registry: " + name)
                self.ranges.append((start, end, owner))
        except (ValueError, KeyError, TypeError) as exc:
            self.errors.append(str(exc))
            self.ranges = []
        self.starts = [r[0] for r in self.ranges]

    def owner(self, uid):
        if uid is None:
            return None
        uid = int(uid)
        i = bisect.bisect_right(self.starts, uid) - 1
        if i >= 0 and uid < self.ranges[i][1]:
            return self.ranges[i][2]
        return uid


def roster(cfg):
    groups = [grp.getgrnam(g) for g in cfg["groups"]]
    all_users = pwd.getpwall()
    names = {0: "root"}
    for user in all_users:
        if cfg["uid_min"] <= user.pw_uid <= cfg["uid_max"] and (
            not groups or any(user.pw_gid == g.gr_gid or user.pw_name in g.gr_mem for g in groups)
        ):
            names[user.pw_uid] = user.pw_name
    text, registry = "", None
    try:
        for key in ("subuid_file", "registry_file"):
            path = Path(cfg[key])
            if not cfg[key] or (
                key == "subuid_file" and not path.exists() and not cfg["registry_file"]
            ):
                continue
            trusted(path)
            if key == "subuid_file":
                text = path.read_text()
            else:
                registry = json.loads(path.read_text())
                if not isinstance(registry, dict) or not isinstance(registry.get("accounts"), dict):
                    raise ValueError("invalid subuid registry")
        mapper = IdentityMap({u.pw_name: u.pw_uid for u in all_users}, text, registry)
    except (OSError, ValueError, AttributeError) as err:
        mapper = IdentityMap({}, "")
        mapper.errors.append(str(err))
    return names, mapper


def allocate(names, previous, capacity):
    # Keep survivors in place, recycle removed UIDs. Do not steal a live slot.
    slots = {-1: 0, 0: 1}
    slots.update((uid, n) for uid, n in previous.items() if uid in names and 1 < n < capacity)
    free = sorted(set(range(2, capacity)) - set(slots.values()))
    slots.update(zip(sorted(names.keys() - slots.keys()), free))
    return slots


def query(*args):
    result = run(*args, timeout=4)
    # ss -e optionally resolves a socket's creation cgroup. The creator
    # can have exited. UID and inode remain available, and process identity
    # is verified independently using the live SSH FDs and /proc.
    optional = {"Failed to find cgroup2 mount", "Failed to open cgroup2 by ID"}
    if any(
        line.strip() and (args[0] != "ss" or line.strip() not in optional)
        for line in result.stderr.splitlines()
    ):
        raise RuntimeError("unexpected kernel diagnostics from " + args[0])
    return result.stdout


def endpoint(text):
    host, port = text.rsplit(":", 1)
    addr = ipaddress.ip_address(host.split("%", 1)[0].strip("[]"))
    return (addr.ipv4_mapped or addr) if addr.version == 6 else addr, int(port)


def local_addresses():
    data = json.loads(query("ip", "-j", "address", "show"))
    return {
        ipaddress.ip_address(a["local"])
        for interface in data
        for a in interface.get("addr_info", [])
        if a.get("family") in ("inet", "inet6")
    }


def external(local, peer, own, prefixes):
    return not (
        local.is_loopback
        or peer in own
        or (peer.version == 6 and peer not in GLOBAL6)
        or any(peer in prefix for prefix in prefixes)
    )


def user_scopes(cgroup):
    return {
        int(x)
        for x in re.findall(
            r"^(?:\d+:name=systemd:|0::)/user\.slice/user-(\d+)\.slice(?:/|$)",
            cgroup,
            re.M,
        )
    }


def trusted_process(exe, paths):
    target = os.readlink(exe)
    return target in paths and os.path.samefile(exe, target)


def process_identity(pid, trusted):
    base = Path("/proc") / str(pid)
    try:
        if not trusted_process(base / "exe", trusted):
            return None
        status = (base / "status").read_text()
        match = re.search(r"^Uid:\s+(\d+)\s+(\d+)", status, re.M)
        if not match:
            return None
        cgroup = (base / "cgroup").read_text()
        scopes = user_scopes(cgroup)
        try:
            loginuid = int((base / "loginuid").read_text())
        except (OSError, ValueError):
            loginuid = None
        return {"uid": int(match.group(2)), "scopes": scopes, "loginuid": loginuid}
    except (OSError, ValueError):
        return None


def owner(socket_uid, local_port, process_ids, resolver, ssh_ports=(22,)):
    if socket_uid != 0:
        return socket_uid
    ssh = [result for pid in process_ids if (result := resolver(pid)) is not None]
    if not ssh:
        return None if local_port in ssh_ports else 0
    scopes = set().union(*(item["scopes"] for item in ssh))
    users = {item["uid"] for item in ssh if item["uid"] != 0}
    if len(scopes) == 1 and users.issubset(scopes):
        return next(iter(scopes))
    # A validated ssh process still identifies the user when its scope has gone away.
    if (
        not scopes
        and not users
        and local_port in ssh_ports
        and all(item.get("loginuid") == 0 for item in ssh)
    ):
        return 0
    if not scopes and len(users) == 1:
        uid = next(iter(users))
        if any(item.get("loginuid") == uid for item in ssh):
            return uid
    return None


def ssh_socket_pids(trusted):
    """Index FDs of the configured SSH executables only."""
    found = collections.defaultdict(set)
    with os.scandir("/proc") as processes:
        for proc in processes:
            if not proc.name.isdecimal():
                continue
            try:
                if not trusted_process(proc.path + "/exe", trusted):
                    continue
                with os.scandir(proc.path + "/fd") as descriptors:
                    for fd in descriptors:
                        try:
                            target = os.readlink(fd.path)
                        except OSError:
                            continue
                        if target.startswith("socket:[") and target.endswith("]"):
                            found[target[8:-1]].add(int(proc.name))
            except OSError:
                continue
    return found


def scan(net, slots, mapper, previous=None):
    """Use kernel socket UIDs and trusted sshd FDs, never user command lines."""
    fds = ssh_socket_pids(net["ssh_executables"])
    cache = {}

    def resolve(pid):
        if pid not in cache:
            cache[pid] = process_identity(pid, net["ssh_executables"])
        return cache[pid]

    prefixes = networks(net)
    own = local_addresses()
    flows, udp = {}, collections.defaultdict(set)
    counts, ssh_counts = collections.Counter(), collections.Counter()
    errors = 0
    unassigned = 0
    for proto, opts in [
        (
            "tcp",
            [
                "-HtenO",
                "state",
                "established",
                "state",
                "close-wait",
                "state",
                "fin-wait-1",
                "state",
                "last-ack",
                "state",
                "closing",
            ],
        ),
        ("udp", ["-HuenOa"]),
    ]:
        raw = query("ss", *opts)
        for line in raw.splitlines():
            fields = line.split()
            idx = 2 if fields and fields[0].isdigit() else 3
            try:
                local, peer = fields[idx : idx + 2]
                uid = re.search(r"\buid:(\d+)", line)
                uid = int(uid[1]) if uid else 0
                lp = int(local.rsplit(":", 1)[1])
                if proto == "udp" and peer.endswith(":*"):
                    addr = local.rsplit(":", 1)[0].strip("[]")
                    if addr == "*" or ":" in addr:
                        udp[("::", lp)].add(mapper.owner(uid))
                    if addr == "*" or ":" not in addr:
                        udp[("0.0.0.0", lp)].add(mapper.owner(uid))
                    continue
                lip, lp = endpoint(local)
                pip, pp = endpoint(peer)
                if lip.version != pip.version or not external(lip, pip, own, prefixes):
                    continue
                is_ssh = proto == "tcp" and lp in net["ssh_ports"]
                if proto == "tcp" and fields[0] in ("FIN-WAIT-1", "LAST-ACK", "CLOSING"):
                    # An orphaned socket can send buffered data after losing its
                    # UID. Keep only a previously authenticated exact match.
                    key = (proto, str(lip), lp, str(pip), pp)
                    slot = (previous or {}).get(key, 0)
                    if slot or is_ssh:
                        flows[key] = (slot, is_ssh)
                    else:
                        counts[0] += 1
                    continue
                if uid == 0 and proto == "tcp":
                    ino = re.search(r"\bino:(\d+)", line)
                    processes = fds.get(ino[1], ()) if ino else ()
                    uid = owner(uid, lp, processes, resolve, net["ssh_ports"])
                uid = mapper.owner(uid)
                if is_ssh and uid is None:
                    unassigned += 1
                    continue
                slot = slots.get(uid, 0)
                if slot or is_ssh or proto == "udp":
                    flows[(proto, str(lip), lp, str(pip), pp)] = (slot, is_ssh)
                else:
                    counts[0] += 1
            except (ValueError, IndexError):
                errors += 1
    for (ip, lp), owners in udp.items():
        slot = slots.get(next(iter(owners)), 0) if len(owners) == 1 else 0
        if slot and lp:
            flows[("udp", ip, lp, "", 0)] = (slot, False)
    # Admit authenticated SSH first. Excess non-SSH flows hit the default
    # queue, never a free pass. Bounded rule count even under connection churn.
    result = {}
    for key in sorted(flows, key=lambda k: (not flows[k][1], k))[: net["max_flows"]]:
        slot, ssh = flows[key]
        counts[slot] += 1
        if ssh:
            ssh_counts[slot] += 1
        result[key] = slot
    return result, dict(
        flow_count=len(result),
        overflow=len(flows) - len(result),
        unresolved_ssh=unassigned,
        parse_errors=errors,
        connections=dict(counts),
        ssh=dict(ssh_counts),
        identity_errors=len(mapper.errors),
    )
