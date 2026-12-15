"""Terminal view, health checks and explicit service transitions."""

import argparse
import json
import os
import re
import shutil
import sys
import time
import uuid
from pathlib import Path

from . import __version__, config, identity, link, service
from .common import RUNTIME, SAFE_PATH, locked, private, read, run, save

UNIT = "bandwidthctl.service"
TIMER = "bandwidthctl-rollback"
ENTRY = "/usr/local/bin/bandwidthctl"


def duration(value):
    m = re.fullmatch(r"([0-9]+)([smh]?)", value)
    if not m:
        raise argparse.ArgumentTypeError("例如 600、10m、1h")
    return int(m[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[m[2]]


def parser():
    p = argparse.ArgumentParser(
        description="按 Linux 账户共享公网带宽。默认显示状态，速率单位为 Mbit/s。"
    )
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)

    def view_options(cmd, suppress=False):
        group = cmd.add_mutually_exclusive_group()
        for arg, label in [("--watch", "持续刷新"), ("--json", "输出 JSON")]:
            group.add_argument(
                arg,
                action="store_true",
                help=label,
                default=argparse.SUPPRESS if suppress else False,
            )

    view_options(p)
    sub = p.add_subparsers(dest="command", metavar="命令")

    def add(name, desc):
        return sub.add_parser(name, help=desc, description=desc)

    view_options(add("status", "显示上下行、SSH、临时上限和告警"), True)
    add("check", "核对实时分类、队列、重定向和速率")
    add("doctor", "检查配置、身份来源和现有网络环境")
    limit = add("limit", "临时限制账户的公网合计，覆盖该账户上次设置，省略的方向恢复公平共享")
    limit.add_argument("user", metavar="账户")
    for s, desc in [("download", "下行"), ("upload", "上行")]:
        limit.add_argument("--" + s, metavar="Mbit/s", type=int, help=desc + "整数上限")
    limit.add_argument("--duration", type=duration, default=600, help="10s 至 24h，默认 10m")
    add("clear", "立即恢复账户的自动公平共享").add_argument("user", metavar="账户")
    trial = add("trial", "启动试用，逾期未 enable 将自动撤销")
    trial.add_argument("--duration", type=duration, default=300, help="60s 至 30m，默认 5m")
    add("enable", "核验试用并启用开机启动")
    add("disable", "停用并撤销受管规则")
    add("help", "显示帮助").add_argument("topic", nargs="?", choices=list(sub.choices))
    return p


def render(data, columns):
    if not data.get("accounts"):
        return "bandwidthctl  " + data["phase"] + "  " + ", ".join(data.get("alerts", []))
    lines = [f"bandwidthctl  {data['phase']}  {data.get('age', 0):.1f}s  Mbit/s"]
    for s, label in [("download", "DOWN"), ("upload", "UP")]:
        row = data[s]
        lines.append(f"{label:4} {row['queue']:7.2f}/{row['limit']:<4}  NIC {row['nic']:8.2f}")
    lines.append(
        f"login <= {data['login_mbps']} inside  |  flows {data.get('flow_count', 0)}  |  repairs {data['repairs']}"
    )
    if data["alerts"]:
        lines.append("! " + ", ".join(data["alerts"]))
    width = max(8, min(32, columns - 56))
    narrow = columns < 64
    lines.append(
        f"{'ACCOUNT':<{width}} {'DOWN':>7} {'UP':>7} {'SSH':>4}"
        + ("" if narrow else " FLOWS LIMIT D/U      LEFT")
    )
    for row in data["accounts"]:
        name = (
            row["account"] if row["kind"] not in ("login", "unknown") else "[" + row["kind"] + "]"
        )
        name = "".join(c if c.isprintable() else "?" for c in name)
        if len(name) > width:
            name = name[: width - 1] + "~"
        cap = "/".join(str(row.get(s + "_limit") or "-") for s in ("download", "upload"))
        left = str(row["expires_in"]) + "s" if row["expires_in"] else "-"
        line = f"{name:<{width}} {row['download']:7.2f} {row['upload']:7.2f} {row['ssh']:4}"
        if not narrow:
            line += f" {row['flows']:5} {cap:11} {left:>6}"
        elif cap != "-/-":
            line += "\n  limit D/U " + cap + "  " + left
        lines.append(line)
    return "\n".join(lines)


def display(args):
    while True:
        data = service.status()
        if args.json:
            print(json.dumps(data, ensure_ascii=False))
            return
        if args.watch and sys.stdout.isatty():
            print("\033[H\033[2J", end="")
        print(render(data, shutil.get_terminal_size((80, 24)).columns), flush=True)
        if not args.watch:
            return
        time.sleep(1)


def doctor(cfg):
    for tool in ("ip", "tc", "ss", "systemctl", "systemd-run"):
        if not shutil.which(tool, path=SAFE_PATH):
            raise RuntimeError("missing " + tool)
    names, mapper = identity.roster(cfg)
    if mapper.errors:
        raise RuntimeError(mapper.errors[0])
    slots = identity.allocate(names, {}, cfg["slots"])
    if names.keys() - slots.keys():
        raise RuntimeError("insufficient account slots")
    flows, stats = identity.scan(cfg, slots, mapper)
    if stats["overflow"] or stats["parse_errors"]:
        raise RuntimeError("flow capacity or socket parse failure")
    if (RUNTIME / "private" / "lease.json").exists():
        service.check(cfg)
        state = "active"
    else:
        link.baseline(cfg)
        state = "ready for trial"
    print(f"OK {state}, interface {cfg['interface']}, accounts {len(names)}, flows {len(flows)}")


def stop_timer(rt):
    (rt / "trial.json").unlink(missing_ok=True)
    run("systemctl", "stop", TIMER + ".timer", check=False)


def disable(rt):
    run("systemctl", "disable", "--now", UNIT, timeout=75)
    service.finish()
    stop_timer(rt)
    print("disabled, managed rules withdrawn")


def trial(rt, cfg, seconds):
    if not 60 <= seconds <= 1800:
        raise ValueError("trial must last 60..1800 seconds")
    if any(
        not run("systemctl", op, "--quiet", UNIT, check=False).returncode
        for op in ("is-active", "is-enabled")
    ):
        raise RuntimeError("service already running or enabled")
    if (rt / "lease.json").exists() or (rt / "trial.json").exists():
        raise RuntimeError("existing lease or trial")
    doctor(cfg)
    nonce = uuid.uuid4().hex
    run(
        "systemd-run",
        "--collect",
        "--unit=" + TIMER,
        "--on-active=" + str(seconds) + "s",
        "--timer-property=AccuracySec=1s",
        ENTRY,
        "_rollback",
        nonce,
    )
    save(rt / "trial.json", dict(token=nonce))
    try:
        run("systemctl", "start", UNIT, timeout=65)
        service.check(cfg)
    except Exception:
        disable(rt)
        raise
    print(f"trial {seconds}s, test a new SSH connection then run bandwidthctl enable")


def main():
    os.umask(0o077)
    internal = sys.argv[1:2]
    if internal and internal[0].startswith("_") and os.geteuid() == 0:
        if internal == ["_serve"]:
            service.serve(config.load())
        elif internal == ["_finish"]:
            service.finish(failed=os.environ.get("SERVICE_RESULT", "success") != "success")
        elif internal == ["_rollback"] and len(sys.argv) == 3:
            rt = private(RUNTIME)
            with locked(rt / "control.lock"):
                if read(rt / "trial.json", {}).get("token") == sys.argv[2]:
                    disable(rt)
        elif internal == ["_config"] and len(sys.argv) == 3:
            config.load(Path(sys.argv[2]))
        else:
            raise ValueError("invalid internal command")
        return
    p = parser()
    args = p.parse_args()
    cmd = args.command
    if cmd == "help":
        p.parse_args(([args.topic] if args.topic else []) + ["--help"])
    if cmd in (None, "status"):
        display(args)
        return
    if os.geteuid():
        p.error("管理操作需要 root")
    rt = private(RUNTIME)
    with locked(rt / "control.lock"):
        if cmd == "disable":
            disable(rt)
            return
        cfg = config.load()
        if cmd == "doctor":
            doctor(cfg)
        elif cmd == "check":
            data = service.check(cfg)
            print(
                "OK",
                data["phase"],
                "download",
                cfg["download_mbps"],
                "upload",
                cfg["upload_mbps"],
                "login",
                cfg["login_mbps"],
                "Mbit/s",
                *data["alerts"],
            )
        elif cmd == "trial":
            trial(rt, cfg, args.duration)
        elif cmd == "enable":
            service.check(cfg)
            run("systemctl", "is-active", "--quiet", UNIT)
            run("systemctl", "enable", UNIT)
            stop_timer(rt)
            print("enabled, policy verified")
        elif cmd in ("limit", "clear"):
            limits = {
                s: getattr(args, s) for s in config.SIDES if getattr(args, s, None) is not None
            }
            if cmd == "limit" and not limits:
                p.error("请指定 --download 或 --upload")
            service.limit(cfg, args.user, limits, getattr(args, "duration", 600))
            print(
                args.user,
                "automatic sharing" if not limits else f"{limits} Mbit/s for {args.duration}s",
            )


def entry():
    try:
        main()
    except KeyboardInterrupt:
        return
    except Exception as exc:
        sys.exit(f"bandwidthctl: {exc}")
