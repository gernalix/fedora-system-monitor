"""Storage boundaries for the local context projection. Linux hosts only."""

from __future__ import annotations

import os
from pathlib import Path
import stat


class ContextIndexError(RuntimeError):
    """Raised when the derived context index cannot be updated safely."""


def component(value: str) -> str:
    if not value or value in {".", "..", ".git"} or any(
        c in value for c in "/\\\x00\r\n"
    ) or len(value.encode("utf-8")) > 224:
        raise ContextIndexError("Invalid context storage key")
    return value


def check_path(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts or ".git" in path.parts:
        raise ContextIndexError("Expected an absolute local path outside Git")
    for item in (*reversed(path.parents), path):
        if item.is_symlink():
            raise ContextIndexError("Links are not accepted in context paths")
        if not item.is_dir():
            continue
        if os.path.lexists(item / ".git") or (
            (item / "HEAD").is_file() and (item / "objects").is_dir()
        ):
            raise ContextIndexError("A Git checkout cannot hold context data")
        info = item.stat()
        if info.st_uid not in (0, os.geteuid()) or (
            info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
        ):
            raise ContextIndexError("Context path has an untrusted ancestor")


def private_root(root: Path, *, create: bool = False) -> Path:
    check_path(root)
    if create:
        for directory in (*reversed(root.parents), root):
            if not directory.exists():
                directory.mkdir(mode=0o700)
    try:
        info = root.lstat()
    except OSError as exc:
        raise ContextIndexError("Private context directory unavailable") from exc
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ContextIndexError("Expected an operator-owned directory with mode 0700")
    return root


def private_file(path: Path) -> Path:
    check_path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return path
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
        raise ContextIndexError("Expected a private regular file with mode 0600")
    return path


def prepare_parent(path: Path, root: Path) -> None:
    private_file(path)
    parent = root
    for part in path.parent.relative_to(root).parts:
        parent = parent / component(part)
        parent.mkdir(mode=0o700, exist_ok=True)
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise ContextIndexError("Unsafe context subdirectory")
        if stat.S_IMODE(info.st_mode) == 0o750:
            # Upgrade only legacy directories inside the private output tree.
            parent.chmod(0o700)
        if stat.S_IMODE(parent.stat().st_mode) != 0o700:
            raise ContextIndexError("Expected mode 0700 in the context tree")
