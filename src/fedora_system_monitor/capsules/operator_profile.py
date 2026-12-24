"""Resolve the deployment's operator without trusting the process environment."""

from __future__ import annotations

import os
from pathlib import Path
import pwd
import stat
import tomllib

_INSTALLED = Path("/usr/local/libexec/fedora-system-monitor/fedora_system_monitor/capsules")


def _operator() -> tuple[str, Path]:
    # Only the root-owned installed copy has an operator binding. A checkout
    # (including a CI job) must never use live configuration or a local override.
    if Path(__file__).parent == _INSTALLED:
        binding = Path("/etc/fedora-system-monitor/config.toml")
        info = binding.lstat()
        if (info.st_uid != 0 or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise RuntimeError("Unsafe operator binding")
        with binding.open("rb") as stream:
            operator = tomllib.load(stream).get("monitor", {}).get("operator_user")
        if not operator:
            raise RuntimeError("The installed configuration must bind an operator")
        account = pwd.getpwnam(operator)
        if not account.pw_uid:
            raise RuntimeError("An unprivileged operator account is required")
    else:
        account = pwd.getpwuid(os.geteuid())
        if not account.pw_uid:
            return "unconfigured", Path("/nonexistent")
    return account.pw_name, Path(account.pw_dir)


OPERATOR_USER, OPERATOR_HOME = _operator()
