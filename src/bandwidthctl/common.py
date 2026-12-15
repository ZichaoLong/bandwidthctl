import contextlib
import fcntl
import json
import os
import socket
import subprocess
import tempfile
from pathlib import Path

RUNTIME = Path("/run/bandwidthctl")
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin"


def run(*args, stdin=None, timeout=10, check=True):
    proc = subprocess.run(
        [str(x) for x in args],
        capture_output=True,
        input=stdin,
        text=True,
        timeout=timeout,
        errors="replace",
        cwd="/",
        env={"PATH": SAFE_PATH, "LC_ALL": "C"},
    )
    if check and proc.returncode:
        raise RuntimeError(
            f"{args[0]} {args[1]} failed ({proc.returncode}): {proc.stderr.strip()[:300]}"
        )
    return proc


def save(path, data, public=False):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        try:
            json.dump(data, out, ensure_ascii=False)
            out.write("\n")
            out.flush()
            if public:
                os.fchmod(out.fileno(), 0o644)
            os.replace(out.name, path)
        finally:
            Path(out.name).unlink(missing_ok=True)


def read(path, default=None):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


@contextlib.contextmanager
def locked(path, wait=True):
    with path.open("a") as out:
        fcntl.flock(out, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        yield


def private(base):
    for path, mode in ((base, 0o755), (base / "private", 0o700)):
        path.mkdir(mode=mode, exist_ok=True)
        st = path.lstat()
        if not path.is_dir() or path.is_symlink() or st.st_uid or st.st_mode & 0o022:
            raise RuntimeError(f"unsafe runtime directory {path}")
        path.chmod(mode)
    return path


def notify(message):
    address = os.getenv("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect("\0" + address[1:] if address.startswith("@") else address)
            sock.sendall(message.encode())
