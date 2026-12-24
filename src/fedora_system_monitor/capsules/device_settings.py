"""Private, immutable device assignment used by the privileged backup probe."""

from __future__ import annotations

import argparse
from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile

SETTINGS = Path("/var/lib/fedora-system-monitor/private/private-settings.sqlite")
DEVICE_DIR = Path("/dev/disk/by-uuid")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _uuid(value: object) -> str:
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise ValueError("Invalid backup device identifier")
    return value


def _safe_parent(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts or ".git" in path.parts:
        raise ValueError("Unsafe settings path")
    for item in reversed(path.parents):
        if (item.is_symlink() or os.path.lexists(item / ".git")
                or ((item / "HEAD").is_file() and (item / "objects").is_dir())):
            raise ValueError("Unsafe settings directory")
        if item.exists():
            info = item.stat()
            if info.st_uid not in (0, os.geteuid()) or (
                info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
            ):
                raise ValueError("Untrusted settings directory")
    if path.parent.exists():
        info = path.parent.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Backup settings require a private directory")


def backup_device(path: Path = SETTINGS) -> Path:
    _safe_parent(path)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("Unsafe device settings")
    if any(os.path.lexists(str(path) + tail) for tail in ("-wal", "-shm", "-journal")):
        raise ValueError("Expected finalized device settings")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        rows = db.execute("SELECT purpose, filesystem_uuid FROM devices LIMIT 2").fetchall()
        if len(rows) != 1 or rows[0][0] != "restic":
            raise ValueError("Expected one backup assignment")
        return DEVICE_DIR / _uuid(rows[0][1])


def initialize(value: str, path: Path = SETTINGS) -> None:
    """Create once. Never modify or overwrite an existing assignment."""
    expected = DEVICE_DIR / _uuid(value)
    _safe_parent(path)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    if os.path.lexists(path):
        if backup_device(path) != expected:
            raise ValueError("A different backup assignment already exists")
        return
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        pending = Path(tmp) / "device.sqlite"
        pending.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(pending)) as db:
            with db:
                db.execute("CREATE TABLE devices(purpose TEXT PRIMARY KEY NOT NULL "
                           "CHECK(purpose='restic'), filesystem_uuid TEXT NOT NULL)")
                db.execute("INSERT INTO devices VALUES ('restic', ?)", (value,))
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("Device settings failed integrity check")
        if backup_device(pending) != expected:
            raise ValueError("Device settings failed readback")
        os.link(pending, path)
        pending.unlink()
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    if backup_device(path) != expected:
        raise ValueError("Device assignment was not preserved")


def import_previous(source: Path, path: Path = SETTINGS) -> None:
    """Read one literal from the prior installed module, without executing it."""
    if not os.path.lexists(source):
        return
    info = source.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o022 or info.st_size > 256_000
            or source.resolve() != source):
        raise ValueError("Unsafe previous runtime")
    text = source.read_text(encoding="utf-8")
    if "T7_UUID_LINK" not in text:
        return
    matches = re.findall(r'^T7_UUID_LINK = Path\("/dev/disk/by-uuid/([^"]+)"\)$', text, re.M)
    if len(matches) != 1:
        raise ValueError("Review previous device assignment before installing")
    initialize(matches[0], path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--import-previous", type=Path)
    source.add_argument("--initialize-from-stdin", action="store_true")
    args = parser.parse_args()
    try:
        if args.import_previous:
            import_previous(args.import_previous)
        else:
            initialize(sys.stdin.readline(128).strip())
    except (OSError, sqlite3.Error, ValueError):
        parser.exit(1, "Could not verify backup device settings. Existing assignments are preserved.\n")


if __name__ == "__main__":
    main()
