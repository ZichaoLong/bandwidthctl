"""Create a reproducible platform-independent release with no worktree metadata."""

import gzip
import hashlib
import os
import sys
import tarfile
from pathlib import Path

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base / "src"))
from bandwidthctl import __version__  # noqa: E402

os.chdir(base)
folder = Path("dist")
folder.mkdir(exist_ok=True)
name = "bandwidthctl-" + __version__
archive = folder / (name + ".tar.gz")
patterns = [
    "README.md",
    "CHANGELOG.md",
    "bandwidthctl",
    "install.sh",
    "src/bandwidthctl/*.py",
    "docs/*.md",
    "config/config.toml",
    "systemd/bandwidthctl.service",
    "packaging/*.py",
    "packaging/_bandwidthctl",
    "packaging/bandwidthctl.bash",
    "tests/*.py",
]
files = []
for pattern in patterns:
    found = list(Path(".").glob(pattern))
    if not found or any(p.is_symlink() or not p.is_file() for p in found):
        sys.exit("invalid release input: " + pattern)
    files += found
with (
    archive.open("wb") as stream,
    gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as zipped,
):
    with tarfile.open(fileobj=zipped, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for path in sorted(files):
            info = tar.gettarinfo(str(path), arcname=name + "/" + str(path))
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if str(path) in ("bandwidthctl", "install.sh") else 0o644
            with path.open("rb") as src:
                tar.addfile(info, src)
line = hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n"
(folder / "SHA256SUMS").write_text(line)
print(line, end="")
