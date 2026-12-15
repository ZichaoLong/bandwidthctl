"""Reconcile live sockets and kernel shaping, keeping the base in the kernel."""

import os
import signal
import sys
import time

from . import __version__, identity, link, queues
from .common import RUNTIME, locked, notify, private, read, save
from .config import SIDES


def valid_caps(data, names, now):
    return {
        int(uid): row
        for uid, row in data.items()
        if row["until"] > now and names.get(int(uid)) == row["name"] and int(uid) > 0
    }


def by_slot(caps, slots):
    return {slots[uid]: row for uid, row in caps.items() if uid in slots}


def rates(previous, current, seconds):
    return {
        s: {
            key: round(max(0, n - previous.get(s, {}).get(key, n)) * 8e-6 / seconds, 3)
            for key, n in current[s].items()
            if key != "drops"
        }
        for s in SIDES
    }


def table_rows(names, slots, stats, caps, speed, old_slots, now):
    result = []
    for uid, slot in slots.items():
        key = queues.minor(slot)
        cap = caps.get(uid, {})
        row = dict(
            account="unknown" if uid == -1 else names[uid],
            kind="unknown" if uid == -1 else "admin" if uid == 0 else "account",
            flows=stats.get("connections", {}).get(slot, 0),
            ssh=stats.get("ssh", {}).get(slot, 0),
            expires_in=max(0, round(cap.get("until", now) - now)),
        )
        for s in SIDES:
            row[s] = speed[s].get(key, 0) if old_slots.get(uid) == slot else 0
            row[s + "_limit"] = cap.get(s)
        result.append(row)
    result.append(
        dict(
            account="login",
            kind="login",
            flows=stats.get("unresolved_ssh", 0),
            ssh=stats.get("unresolved_ssh", 0),
            expires_in=0,
            **{s: speed[s].get("10", 0) for s in SIDES},
        )
    )
    return sorted(result, key=lambda r: (-sum(r[s] for s in SIDES), -r["flows"], r["account"]))


class Alerts:
    def __init__(self):
        self.since = {}
        self.live = set()

    def update(self, cfg, now, rows, stats, degraded):
        unknown = next(r for r in rows if r["kind"] == "unknown")
        delayed = {
            "unknown-traffic": any(
                100 * unknown[s] >= cfg["unknown_percent"] * cfg[s + "_mbps"] for s in SIDES
            ),
            "flow-capacity": stats.get("flow_count", 0) * 100
            >= cfg["max_flows"] * cfg["capacity_percent"],
            "account-capacity": (len(rows) - 1) * 100 >= cfg["slots"] * cfg["capacity_percent"],
            "unresolved-ssh": stats.get("unresolved_ssh", 0) > 0,
        }
        active = {
            name
            for name in (
                "identity_errors",
                "parse_errors",
                "overflow",
                "roster_overflow",
            )
            if stats.get(name)
        }
        if degraded:
            active.add(degraded)
        for name, value in delayed.items():
            if value and now - self.since.setdefault(name, now) >= cfg["alert_seconds"]:
                active.add(name)
            if not value:
                self.since.pop(name, None)
        for name in sorted(active - self.live):
            print("warning", name, flush=True)
        for name in sorted(self.live - active):
            print("recovered", name, flush=True)
        self.live = active
        return sorted(active)


class Monitor:
    def __init__(self, base, cfg):
        self.base, self.cfg = base, cfg
        self.rt = private(base)
        self.lease = self.rt / "lease.json"
        self.state = link.prepare(self.lease, cfg)
        self.alerts = Alerts()
        self.slots = {
            int(k): v for k, v in read(self.rt / "verified.json", {}).get("slots", {}).items()
        }
        self.names = {-1: "unknown", 0: "root"}
        self.stats = {}
        self.errors = 0
        self.digests = {}
        self.last_audit = 0
        self.repaired = 0
        self.error = None
        self.ready = False
        self.previous = {}
        self.last = time.monotonic()
        self.caps = {}
        self.by_class = {}
        self.table = queues.FlowTable(cfg["max_flows"])
        self.reset = True

    def snapshot(self, reason):
        current = queues.counters(self.cfg)
        now = time.monotonic()
        speed = rates(self.previous, current, max(0.001, now - self.last))
        self.previous, self.last = current, now
        rows = table_rows(self.names, self.slots, self.stats, self.caps, speed, self.old_slots, now)
        alarms = self.alerts.update(self.cfg, now, rows, self.stats, reason)
        errors = any(
            self.stats.get(k)
            for k in ("overflow", "roster_overflow", "identity_errors", "parse_errors")
        )
        data = dict(
            version=__version__,
            phase="degraded" if errors or reason else "active",
            updated_mono=now,
            updated_at=time.time(),
            audited_mono=self.last_audit,
            interval=self.cfg["poll_seconds"],
            login_mbps=self.cfg["login_mbps"],
            accounts=rows,
            alerts=alarms,
            repairs=self.repaired,
            **{k: v for k, v in self.stats.items() if k not in ("connections", "ssh")},
        )
        for side in SIDES:
            data[side] = dict(
                queue=speed[side].get("1", 0),
                nic=speed[side]["nic"],
                limit=self.cfg[side + "_mbps"],
                drops=current[side]["drops"],
            )
        save(self.base / "status.json", data, True)
        save(
            self.rt / "verified.json",
            dict(
                slots=self.slots,
                caps=self.caps,
                digests=self.digests,
                completed=now,
                token=self.state["token"],
            ),
        )
        return data

    def tick(self):
        cfg = self.cfg
        now = time.monotonic()
        self.old_slots = self.slots
        reason = None
        try:
            names, mapper = identity.roster(cfg)
            slots = identity.allocate(names, self.slots, cfg["slots"])
            stable = {
                slot
                for uid, slot in slots.items()
                if self.slots.get(uid) == slot and self.names.get(uid) == names.get(uid)
            }
            previous = {
                key: slot
                for key, (_, slot) in self.table.live.items()
                if slot in stable and key[0] == "tcp"
            }
            flows, stats = identity.scan(cfg, slots, mapper, previous)
            stats["roster_overflow"] = len(names.keys() - slots.keys())
            self.names, self.slots, self.stats = names, slots, stats
            self.errors = 0
        except Exception as exc:
            self.errors += 1
            if self.errors == 1:
                print("socket inventory unavailable", type(exc).__name__, flush=True)
            reason = "inventory-unavailable"
            # Retain short-lived mappings only during a transient read failure.
            flows = {} if self.errors >= 4 or now - self.last > 10 else None
            if flows is not None:
                self.stats = {}
            if not self.slots or len(self.slots) < 2:
                self.slots = {-1: 0, 0: 1}
            if self.slots.keys() - self.names.keys() - {-1}:
                self.slots = {-1: 0, 0: 1}
        raw = read(self.rt / "limits.json", {})
        caps = valid_caps(raw, self.names, now)
        wanted = by_slot(caps, self.slots)
        changed = self.reset or wanted != self.by_class
        # Verify leased interfaces before every incremental change.
        link.require_owned(self.state)
        if self.reset:
            # Resynchronize existing kernel state on restart without detaching IFBs.
            self.table = queues.FlowTable(cfg["max_flows"])
            link.audit(self.state, wanted, self.table, repair=True)
        elif changed:
            queues.change_caps(cfg, self.by_class, wanted)
        self.caps, self.by_class = caps, wanted
        edited = flows is not None and self.table.update(flows)
        if edited or self.reset:
            self.digests = {
                s: queues.fingerprint(
                    list(queues.login_rules(cfg, s)) + list(self.table.expected(s))
                )
                for s in SIDES
            }
        if changed or now - self.last_audit >= cfg["audit_seconds"]:
            repairs = link.audit(self.state, wanted, self.table, repair=True)
            if repairs:
                self.repaired += 1
                print("restored kernel rules", repairs, flush=True)
            self.last_audit = time.monotonic()
        self.reset = False
        if not self.errors and len(caps) != len(raw):
            save(self.rt / "limits.json", caps)
        return self.snapshot(reason)

    def cycle(self):
        try:
            with locked(self.rt / "state.lock"):
                data = self.tick()
            if self.error:
                print("recovered kernel reconciliation", flush=True)
                self.error = None
            return data["phase"]
        except Exception as exc:
            self.reset = True
            if not self.error:
                print(
                    "kernel reconciliation failed",
                    str(exc)[:240],
                    file=sys.stderr,
                    flush=True,
                )
                self.error = True
            save(
                self.base / "status.json",
                dict(
                    phase="degraded",
                    alerts=["kernel-state"],
                    version=__version__,
                    updated_mono=time.monotonic(),
                    updated_at=time.time(),
                ),
                True,
            )
            return "degraded"


def serve(cfg, base=RUNTIME):
    stopping = False

    def stop(*args):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop)
    rt = private(base)
    with locked(rt / "daemon.lock", wait=False):
        with locked(rt / "state.lock"):
            monitor = Monitor(base, cfg)
        if os.getenv("INVOCATION_ID"):
            print("reconciling traffic policy", __version__, flush=True)
        while not stopping:
            start = time.monotonic()
            phase = monitor.cycle()
            if not monitor.error:
                notify(("" if monitor.ready else "READY=1\n") + "WATCHDOG=1\nSTATUS=" + phase)
                monitor.ready = True
            elif monitor.ready:
                notify("STATUS=degraded, retrying reconciliation")
            until = start + cfg["poll_seconds"]
            while not stopping and time.monotonic() < until:
                time.sleep(min(0.2, max(0, until - time.monotonic())))


def finish(base=RUNTIME, failed=False):
    rt = private(base)
    with locked(rt / "daemon.lock", wait=False), locked(rt / "state.lock"):
        path = rt / "lease.json"
        state = read(path)
        if failed and state and state.get("ready"):
            save(
                base / "status.json",
                dict(
                    phase="degraded",
                    updated_mono=time.monotonic(),
                    alerts=["service-restarting"],
                ),
                True,
            )
            link.audit(state, {}, repair=True)
            print("retained base shaping, login and private bypass", flush=True)
        else:
            link.withdraw(path)
            for name in ("verified.json", "limits.json"):
                (rt / name).unlink(missing_ok=True)
            (base / "status.json").unlink(missing_ok=True)


def status(base=RUNTIME):
    data = read(base / "status.json", {"phase": "inactive"})
    if "updated_mono" in data:
        data["age"] = round(time.monotonic() - data["updated_mono"], 1)
        if not 0 <= data["age"] <= max(10, 3 * data.get("interval", 1)):
            data["phase"] = "stale"
    return data


def check(cfg, base=RUNTIME):
    rt = private(base)
    with locked(rt / "state.lock"):
        data = status(base)
        state = read(rt / "lease.json", {})
        verified = read(rt / "verified.json", {})
        if not state or state["cfg"] != cfg or state.get("token") != verified.get("token"):
            raise RuntimeError("no matching lease, check service and configuration")
        if data.get("updated_mono") != verified["completed"] or data["phase"] != "active":
            raise RuntimeError(f"status {data['phase']} {data.get('alerts', [])}")
        if time.monotonic() - data["audited_mono"] > cfg["audit_seconds"] + 15:
            raise RuntimeError("kernel audit stale")
        slots = {int(k): v for k, v in verified["slots"].items()}
        caps = {int(k): v for k, v in verified["caps"].items()}
        if any(c["until"] + cfg["poll_seconds"] + 1 < time.monotonic() for c in caps.values()):
            raise RuntimeError("expired cap remains")
        link.audit(state, by_slot(caps, slots), digests=verified["digests"])
        return data


def limit(cfg, user, limits, duration, base=RUNTIME):
    rt = private(base)
    names, _ = identity.roster(cfg)
    uid = next((k for k, v in names.items() if user == v and k), None)
    if not uid:
        raise ValueError("specify a managed, non-root account")
    if any(not 1 <= value < cfg[s + "_mbps"] for s, value in limits.items()):
        raise ValueError("cap must be positive and below the corresponding interface limit")
    if not 10 <= duration <= 86400:
        raise ValueError("duration must be 10 seconds to 24 hours")
    key = str(uid)
    with locked(rt / "limits.lock"):
        with locked(rt / "state.lock"):
            verified = read(rt / "verified.json", {})
            if key not in verified.get("slots", {}) or status(base)["phase"] != "active":
                raise RuntimeError("account not currently managed or service degraded")
            saved = read(rt / "limits.json", {})
            if limits:
                saved[key] = dict(name=user, until=time.monotonic() + duration, **limits)
            else:
                saved.pop(key, None)
            save(rt / "limits.json", saved)
        for _ in range((5 + cfg["poll_seconds"]) * 10):
            latest = read(rt / "verified.json", {})
            if latest and latest["caps"].get(key) == saved.get(key):
                return
            time.sleep(0.1)
        raise RuntimeError("update not confirmed, inspect check and status")
