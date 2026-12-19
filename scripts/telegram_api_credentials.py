"""Selected Telegram API fields from the scoped Fedora vault; no session access."""
import json
import os
from pathlib import Path
import subprocess

FIELDS = ("TELEGRAM_API_ID", "TELEGRAM_API_HASH")


def with_vault_api(config: dict[str, str]) -> dict[str, str]:
    runtime = str(Path.home() / ".local/bin/op-credential")
    command = [runtime, "--ref", "FEDORA_TELEGRAM_API_ENV"]
    for name in FIELDS:
        command += ["--var", name]
    child = ("import json,os,stat,sys; stat.S_ISFIFO(os.fstat(1).st_mode) or sys.exit(1); "
             "json.dump({k:os.environ[k] for k in " + repr(FIELDS) + "}, sys.stdout)")
    env = {k: os.environ[k] for k in ("HOME", "USER", "LANG", "XDG_RUNTIME_DIR",
                                      "DBUS_SESSION_BUS_ADDRESS") if k in os.environ}
    try:
        result = subprocess.run(command + ["--", "/usr/bin/python3", "-IBS", "-c", child],
                                text=True, timeout=60, stdin=subprocess.DEVNULL,
                                env={**env, "PATH": "/usr/bin:/bin"},
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if result.returncode or len(result.stdout) > 4096:
            raise ValueError()
        selected = json.loads(result.stdout)
        if not isinstance(selected, dict) or set(selected) != set(FIELDS) or any(not isinstance(v, str) or not v for v in selected.values()):
            raise ValueError()
        if not selected["TELEGRAM_API_ID"].isdigit():
            raise ValueError()
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
        raise RuntimeError("Telegram API credentials unavailable from 1Password without local fallback") from None
    return {**config, **selected}
