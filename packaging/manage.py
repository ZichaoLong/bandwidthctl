"""Install the unpacked distribution into a root or a disposable test tree."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / "src"))
from bandwidthctl import __version__  # noqa: E402

PREFIX = "opt/bandwidthctl"
ENTRY = "usr/local/bin/bandwidthctl"
STATE = "var/lib/bandwidthctl/installed.json"
CONFIG = "etc/bandwidthctl/config.toml"
UNIT = "etc/systemd/system/bandwidthctl.service"
STATIC = {
    UNIT: "systemd/bandwidthctl.service",
    "usr/share/bash-completion/completions/bandwidthctl": "packaging/bandwidthctl.bash",
    "usr/share/zsh/site-functions/_bandwidthctl": "packaging/_bandwidthctl",
}


def digest(path):
    if path.is_symlink():
        return "link " + os.readlink(path)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, content, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(content)
        os.fchmod(out.fileno(), mode)
    os.replace(out.name, path)


def control(*args):
    subprocess.run(args, check=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})


def manage(args):
    root = args.destdir.resolve()
    os.chdir("/")
    live = root == Path("/")
    if not root.is_dir():
        raise ValueError("destination root does not exist")
    if live and os.geteuid():
        raise ValueError("root required")
    state = root / STATE
    installed = json.loads(state.read_text()) if state.exists() else {}
    files = installed.get("files", {})
    if args.packaging_only and args.action != "upgrade":
        raise ValueError("--packaging-only requires upgrade")
    for rel, expected in files.items():
        path = root / rel
        if os.path.lexists(path) and digest(path) != expected:
            raise RuntimeError(f"managed file changed, inspect before continuing: {path}")
    if args.action == "uninstall":
        if not files:
            raise RuntimeError("installation manifest missing")
        if live:
            control(str(root / ENTRY), "disable")
        folders = set()
        for rel in files:
            (root / rel).unlink(missing_ok=True)
            if rel.startswith(PREFIX + "/"):
                folders.update(
                    p
                    for p in (root / rel).parents
                    if p == root / PREFIX or root / PREFIX in p.parents
                )
        state.unlink()
        folders.add(state.parent)
        if args.purge:
            (root / CONFIG).unlink(missing_ok=True)
            folders.add((root / CONFIG).parent)
        for folder in sorted(folders, key=lambda p: -len(p.parts)):
            if folder.exists() and not any(folder.iterdir()):
                folder.rmdir()
        # This program may have removed its own directory. Do not import
        # product modules here. Use the same cleanup for offline images.
        if live:
            control("systemctl", "daemon-reload")
        runtime = root / "run/bandwidthctl"
        rt = runtime / "private"
        for name in ("daemon.lock", "control.lock", "state.lock", "limits.lock"):
            (rt / name).unlink(missing_ok=True)
        for path in (rt, runtime):
            if path.exists() and not any(path.iterdir()):
                path.rmdir()
        print("uninstalled", "configuration removed" if args.purge else "configuration retained")
        return
    if args.purge:
        raise ValueError("--purge only applies to uninstall")
    if bool(files) != (args.action == "upgrade"):
        raise ValueError("use upgrade for an existing installation or install for a new one")
    if live and files and not args.packaging_only:
        if Path("/run/bandwidthctl/private/lease.json").exists() or any(
            subprocess.run(["systemctl", op, "--quiet", "bandwidthctl.service"]).returncode == 0
            for op in ("is-active", "is-enabled")
        ):
            raise RuntimeError("disable the existing policy before upgrading")
    payload = STATIC.copy()
    for pattern in (
        "bandwidthctl",
        "src/bandwidthctl/*.py",
        "docs/*.md",
        "README.md",
        "CHANGELOG.md",
        "config/config.toml",
        "packaging/manage.py",
        "install.sh",
    ):
        for path in SOURCE.glob(pattern):
            payload[PREFIX + "/" + str(path.relative_to(SOURCE))] = str(path.relative_to(SOURCE))
    for rel in list(payload) + [ENTRY]:
        if os.path.lexists(root / rel) and rel not in files:
            raise RuntimeError(f"refusing unmanaged path {rel}")
    if (root / CONFIG).is_symlink():
        raise RuntimeError("configuration may not be a symlink")
    if args.packaging_only:
        if set(files) != set(payload) | {ENTRY} or not all(
            os.path.lexists(root / k) for k in files
        ):
            raise RuntimeError("file set changed, full upgrade required")
        allowed = {"packaging/manage.py", "install.sh", "CHANGELOG.md", "README.md"}
        for rel, src in payload.items():
            if src in allowed or src.startswith("docs/"):
                continue
            active = (root / rel).read_bytes()
            if src == "src/bandwidthctl/__init__.py":
                old = f'__version__ = "{installed["version"]}"'.encode()
                active = active.replace(old, f'__version__ = "{__version__}"'.encode(), 1)
            if active != (SOURCE / src).read_bytes():
                raise RuntimeError(f"runtime changed ({src}), full upgrade required")
    for rel, src in payload.items():
        if args.packaging_only and digest(root / rel) == digest(SOURCE / src):
            continue
        write(
            root / rel,
            (SOURCE / src).read_bytes(),
            0o755 if src in ("bandwidthctl", "install.sh") else 0o644,
        )
    if not args.packaging_only and not (root / CONFIG).exists():
        write(root / CONFIG, (SOURCE / "config/config.toml").read_bytes(), 0o600)
    (root / ENTRY).parent.mkdir(parents=True, exist_ok=True)
    if not (root / ENTRY).is_symlink():
        (root / ENTRY).symlink_to("/" + PREFIX + "/bandwidthctl")
    for rel in files.keys() - payload.keys() - {ENTRY}:
        (root / rel).unlink(missing_ok=True)
    entries = {rel: digest(root / rel) for rel in list(payload) + [ENTRY]}
    write(state, json.dumps(dict(version=__version__, files=entries), indent=2).encode(), 0o600)
    if args.packaging_only:
        print("packaging updated", __version__, "running process and queues unchanged")
        return
    if live:
        control("systemctl", "daemon-reload")
    print("installed", __version__, "edit /" + CONFIG + " then run bandwidthctl doctor")


if __name__ == "__main__":
    os.umask(0o022)
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=("install", "uninstall", "upgrade"))
    p.add_argument("--purge", action="store_true")
    p.add_argument(
        "--packaging-only", action="store_true", help="require identical runtime and unit"
    )
    p.add_argument("--destdir", type=Path, default=Path("/"), help="offline packaging root")
    try:
        manage(p.parse_args())
    except Exception as exc:
        sys.exit(f"installation: {exc}")
