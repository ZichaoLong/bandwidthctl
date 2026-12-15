"""A flat, deliberately small TOML profile shared by all supported Pythons."""

import grp
import ipaddress
import json
import re
import stat
from pathlib import Path

CONFIG = Path("/etc/bandwidthctl/config.toml")
SIDES = {"upload": "egress", "download": "ingress"}
DEFAULTS = {
    "interface": "",
    "upload_mbps": 0,
    "download_mbps": 0,
    "login_mbps": 2,
    "ssh_ports": [22],
    "ssh_executables": ["/usr/sbin/sshd"],
    "groups": [],
    "uid_min": 1000,
    "uid_max": 65533,
    "subuid_file": "/etc/subuid",
    "registry_file": "",
    "bypass": [],
    "slots": 64,
    "max_flows": 8192,
    "poll_seconds": 1,
    "audit_seconds": 15,
    "unknown_percent": 15,
    "alert_seconds": 30,
    "capacity_percent": 85,
    "download_target_ms": 150,
    "download_interval_ms": 500,
    "upload_target_ms": 20,
    "upload_interval_ms": 150,
}
RESERVED = """0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15
198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 2001:db8::/32""".split()
GLOBAL6 = ipaddress.ip_network("2000::/3")


def networks(cfg):
    return [ipaddress.ip_network(s) for s in RESERVED + cfg["bypass"]]


def parse(text):
    cfg = DEFAULTS.copy()
    seen = set()
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, body = line.partition("=")
        key = key.strip()
        if not sep or key not in cfg or key in seen:
            raise ValueError(f"line {no}: unknown or repeated key {key!r}")
        seen.add(key)
        body = body.strip()
        try:
            val, n = json.JSONDecoder().raw_decode(body)
        except ValueError:
            raise ValueError(
                f"line {no}: use a decimal integer, quoted string or single-line array"
            ) from None
        if body[n:].strip() and not body[n:].lstrip().startswith("#"):
            raise ValueError(f"line {no}: unexpected suffix")
        if type(val) is not type(cfg[key]):
            raise ValueError(f"line {no}: wrong type for {key}")
        if isinstance(val, list):
            item_type = int if key == "ssh_ports" else str
            if any(type(x) is not item_type for x in val) or len(set(val)) != len(val):
                raise ValueError(f"line {no}: invalid or duplicate values")
        cfg[key] = val
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", cfg["interface"]) or cfg[
        "interface"
    ] in ("lo", "bwctl-up", "bwctl-down"):
        raise ValueError("invalid interface")
    for key, lo, hi in (
        ("slots", 3, 256),
        ("max_flows", 8, 32768),
        ("login_mbps", 1, 1000),
        ("poll_seconds", 1, 5),
        ("audit_seconds", 5, 120),
        ("uid_min", 1, 4294967294),
        ("uid_max", cfg["uid_min"], 4294967294),
        ("unknown_percent", 1, 100),
        ("alert_seconds", 5, 3600),
        ("capacity_percent", 1, 100),
    ):
        if not lo <= cfg[key] <= hi:
            raise ValueError(f"{key} must be in {lo}..{hi}")
    for side in SIDES:
        if not cfg["login_mbps"] < cfg[side + "_mbps"] <= 1000:
            raise ValueError(f"expected login_mbps < {side}_mbps <= 1000")
        if not 1 <= cfg[side + "_target_ms"] < cfg[side + "_interval_ms"] <= 5000:
            raise ValueError(f"invalid {side} target or interval")
    if not 1 <= len(cfg["ssh_ports"]) <= 64 or not all(0 < p <= 65535 for p in cfg["ssh_ports"]):
        raise ValueError("invalid ssh_ports")
    if not cfg["ssh_executables"] or any(not name for name in cfg["groups"]):
        raise ValueError("empty executable list or group name")
    paths = cfg["ssh_executables"] + [cfg["registry_file"], cfg["subuid_file"]]
    if any(not p.startswith("/") or "\0" in p for p in paths if p) or "" in cfg["ssh_executables"]:
        raise ValueError("use absolute paths")
    if cfg["registry_file"] and not cfg["subuid_file"]:
        raise ValueError("registry requires subuid_file")
    if len(cfg["bypass"]) > 256 or any(n.prefixlen == 0 for n in networks(cfg)):
        raise ValueError("invalid bypass list")
    return cfg


def trusted(path, executable=False):
    st = path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022:
        raise ValueError(f"unsafe ownership or permissions: {path}")
    if executable and not st.st_mode & 0o111:
        raise ValueError(f"not executable: {path}")


def load(path=CONFIG):
    trusted(path)
    cfg = parse(path.read_text(encoding="utf-8"))
    for name in cfg["groups"]:
        grp.getgrnam(name)
    for path in cfg["ssh_executables"]:
        if Path(path).exists():
            trusted(Path(path), True)
    if not any(Path(p).exists() for p in cfg["ssh_executables"]):
        raise ValueError("no trusted SSH server executable found")
    return cfg
