"""Guarded lifecycle for a single physical interface and two leased IFBs."""

import json
import os
import uuid

from .common import read, run, save
from .config import GLOBAL6, SIDES, networks
from .queues import DEV, batch, filters, qdiscs, verify_side

FIRST = 48000


def links():
    return {r["ifname"]: r for r in json.loads(run("ip", "-j", "-d", "link", "show").stdout)}


def baseline(cfg):
    actual = links()
    name = cfg["interface"]
    if name not in actual or "UP" not in actual[name]["flags"]:
        raise RuntimeError(f"{name} missing or down")
    if set(DEV.values()) & actual.keys():
        raise RuntimeError("IFB name already in use")
    queues = qdiscs(name)
    if any(q["kind"] == "ingress" for q in queues):
        raise RuntimeError("foreign ingress queue")
    for direction in SIDES.values():
        if filters(name, direction):
            raise RuntimeError(f"foreign {direction} filters on {name}")
    return {
        "ifindex": actual[name]["ifindex"],
        "netns": os.readlink("/proc/self/ns/net"),
        "root": root_signature(queues),
        "existing": any(q["kind"] == "clsact" for q in queues),
        "cfg": cfg,
        "token": uuid.uuid4().hex,
        "devices": {},
        "created": False,
    }


def root_signature(rows):
    return sorted([r["kind"], r["handle"]] for r in rows if r.get("root"))


def require_owned(state, allow_missing=False):
    if state["netns"] != os.readlink("/proc/self/ns/net"):
        raise RuntimeError("network namespace changed")
    actual = links()
    name = state["cfg"]["interface"]
    if actual.get(name, {}).get("ifindex") != state["ifindex"]:
        raise RuntimeError("physical interface changed")
    for side, dev in DEV.items():
        row = actual.get(dev)
        if not row and allow_missing:
            continue
        if (
            not row
            or row.get("ifalias") != "bandwidthctl:" + state["token"] + ":" + side
            or (
                row.get("linkinfo", {}).get("info_kind") != "ifb"
                or row["ifindex"] != state["devices"].get(side, row["ifindex"])
            )
        ):
            raise RuntimeError(f"missing IFB or ownership mismatch on {dev}")
    return actual


def redirect_rules(state, side):
    cfg = state["cfg"]
    field = "src_ip" if side == "download" else "dst_ip"
    specs = [
        (
            "ip" if n.version == 4 else "ipv6",
            n.with_prefixlen if n.prefixlen < n.max_prefixlen else str(n.network_address),
            None,
        )
        for n in networks(cfg)
    ]
    specs.extend([("ip", None, DEV[side]), ("ipv6", str(GLOBAL6), DEV[side])])
    handle = int(state["token"][:6], 16) + 1
    for pref, (protocol, prefix, dest) in enumerate(specs, FIRST):
        args = f"{field} {prefix} " if prefix else ""
        action = f"mirred egress redirect dev {dest}" if dest else "pass"
        head = (
            f"dev {cfg['interface']} {SIDES[side]} protocol {protocol} pref {pref} "
            f"handle 0x{handle:x} flower"
        )
        spec = (protocol, handle, {field: prefix} if prefix else {}, dest)
        yield (
            pref,
            (
                spec,
                f"filter add {head} skip_hw {args}action {action}",
                f"filter del {head}",
            ),
        )


def redirect_match(row):
    opt = row.get("options", {})
    if (
        row["kind"] != "flower"
        or row.get("chain", 0)
        or not opt.get("skip_hw")
        or len(opt.get("actions", [])) != 1
    ):
        return None
    act = opt["actions"][0]
    keys = opt["keys"].copy()
    keys.pop("eth_type", None)
    control = act["control_action"]["type"]
    if (
        act["kind"] == "mirred"
        and act.get("direction") == "egress"
        and act.get("mirred_action") == "redirect"
        and control == "stolen"
    ):
        dest = act["to_dev"]
    elif act["kind"] == "gact" and control == "pass":
        dest = None
    else:
        return None
    return row["protocol"], opt["handle"], keys, dest


def redirects(state, cleanup=False):
    cmds = []
    for side, direction in SIDES.items():
        wanted = dict(redirect_rules(state, side))
        for row in filters(state["cfg"]["interface"], direction):
            item = wanted.get(row.get("pref"))
            if not item and cleanup:
                continue
            if not item or redirect_match(row) != item[0]:
                raise RuntimeError(
                    f"foreign or changed filter in {direction} pref {row.get('pref')}"
                )
            wanted.pop(row["pref"])
            if cleanup:
                cmds.append(item[2])
        if not cleanup:
            cmds.extend(item[1] for item in wanted.values())
    return cmds[::-1] if cleanup else cmds


def prepare(path, cfg):
    state = read(path)
    if state:
        if state["cfg"] != cfg:
            raise RuntimeError(
                "existing lease has different configuration, disable before changing it"
            )
        if state.get("ready"):
            require_owned(state)
            return state
        withdraw(path)
    state = baseline(cfg)
    save(path, state)
    try:
        for side, dev in DEV.items():
            tag = "bandwidthctl:" + state["token"] + ":" + side
            run("ip", "link", "add", "name", dev, "type", "ifb")
            run("ip", "link", "set", "dev", dev, "alias", tag)
            row = links()[dev]
            if row.get("ifalias") != tag:
                raise RuntimeError("could not tag IFB")
            state["devices"][side] = row["ifindex"]
            save(path, state)
            run("ip", "link", "set", "dev", dev, "up")
            verify_side(cfg, side, {}, repair=True)
        if not state["existing"]:
            run("tc", "qdisc", "add", "dev", cfg["interface"], "clsact")
            state["created"] = True
            save(path, state)
        batch(redirects(state))
        state["ready"] = True
        save(path, state)
        return state
    except Exception:
        withdraw(path)
        raise


def audit(state, caps, table=None, digests=None, repair=False):
    cfg = state["cfg"]
    actual = require_owned(state)
    name = cfg["interface"]
    queues = qdiscs(name)
    if root_signature(queues) != state["root"] or "UP" not in actual[name]["flags"]:
        raise RuntimeError("physical queue or link changed")
    changes = 0
    missing = redirects(state)
    if not any(r["kind"] == "clsact" for r in queues):
        if not repair or not state["created"]:
            raise RuntimeError("missing clsact")
        run("tc", "qdisc", "add", "dev", name, "clsact")
        changes += 1
    for side, dev in DEV.items():
        if "UP" not in actual[dev]["flags"]:
            if not repair:
                raise RuntimeError(f"{dev} is down")
            run("ip", "link", "set", "dev", dev, "up")
            changes += 1
        changes += verify_side(cfg, side, caps, table, (digests or {}).get(side), repair)
    if missing:
        if not repair:
            raise RuntimeError(f"{len(missing)} redirects or bypasses missing")
        batch(missing)
        if redirects(state):
            raise RuntimeError("failed to restore redirects")
        changes += len(missing)
    return changes


def withdraw(path):
    state = read(path)
    if not state:
        return
    actual = require_owned(state, allow_missing=True)
    name = state["cfg"]["interface"]
    batch(redirects(state, cleanup=True))
    for dev in DEV.values():
        if dev in actual:
            run("ip", "link", "del", "dev", dev)
    if (
        state["created"]
        and any(q["kind"] == "clsact" for q in qdiscs(name))
        and not any(filters(name, d) for d in SIDES.values())
    ):
        run("tc", "qdisc", "del", "dev", name, "clsact")
    path.unlink()
