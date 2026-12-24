"""Render host-specific system units outside the source tree."""

from __future__ import annotations

import argparse
import grp
import os
from pathlib import Path
import pwd
import re
import stat
import tomllib

_ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,62}")
_HOME = re.compile(r"(?:/[A-Za-z0-9_.+-]+)+")


def select_operator(config: Path, caller: str) -> tuple[str, str, Path]:
    name = caller
    if os.path.lexists(config):
        info = config.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Unsafe system configuration")
        with config.open("rb") as stream:
            doc = tomllib.load(stream)
        name = doc.get("monitor", {}).get("operator_user")
    if not isinstance(name, str) or not _ACCOUNT.fullmatch(name):
        raise ValueError("Specify a non-root operator")
    account = pwd.getpwnam(name)
    group = grp.getgrgid(account.pw_gid)
    home = Path(account.pw_dir)
    if (account.pw_name != name or not account.pw_uid or not account.pw_gid
            or not _ACCOUNT.fullmatch(group.gr_name)
            or not _HOME.fullmatch(account.pw_dir) or str(home) != account.pw_dir
            or ".." in home.parts or home.resolve() != home):
        raise ValueError("Unsafe operator account")
    info = home.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != account.pw_uid or info.st_mode & 0o022:
        raise ValueError("Unsafe operator home")
    if set(group.gr_mem) - {name} or any(
        item.pw_gid == account.pw_gid and item.pw_name != name for item in pwd.getpwall()
    ):
        raise ValueError("The monitor database needs a private operator group")
    return name, group.gr_name, home


def render(root: Path, output: Path, operator: str, group: str, home: Path) -> None:
    tokens = {"@OPERATOR@": operator, "@OPERATOR_HOME@": str(home), "@GROUP@": group}
    target = output / "systemd"
    target.mkdir(mode=0o700)
    for path in sorted((root / "systemd").iterdir()):
        if path.suffix not in (".service", ".path", ".timer"):
            continue
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("Invalid unit template")
        content = path.read_text(encoding="utf-8")
        for key, value in tokens.items():
            content = content.replace(key, value)
        if re.search(r"@[A-Z_]+@", content):
            raise ValueError("Unresolved unit parameter")
        (target / path.name).write_text(content, encoding="utf-8")
    config = (root / "config/fedora-system-monitor.toml").read_text(encoding="utf-8")
    configured = config.replace("[monitor]\n", f'[monitor]\noperator_user = "{operator}"\n', 1)
    if tomllib.loads(configured)["monitor"]["operator_user"] != operator:
        raise ValueError("Missing operator in rendered configuration")
    (output / "config.toml").write_text(configured, encoding="utf-8")
    (output / "operator").write_text(operator + "\n", encoding="ascii")
    (output / "group").write_text(group + "\n", encoding="ascii")
    (output / "home").write_text(str(home) + "\n", encoding="ascii")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("caller")
    args = parser.parse_args()
    try:
        selected = select_operator(args.config, args.caller)
        render(Path(__file__).resolve().parents[1], args.output, *selected)
    except (OSError, KeyError, ValueError, TypeError, AttributeError):
        parser.exit(1, "Cannot safely resolve the operator, private group or installation paths.\n")
