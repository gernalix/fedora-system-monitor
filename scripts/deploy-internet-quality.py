#!/usr/bin/python3 -I
"""One-time scoped upgrade of an installed v8 FSM, without replacing other components."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
BASE = "945505baab12fc3c117b1ceb30e5dcc33bc1a6d4"
LIB = Path("/usr/local/libexec/fedora-system-monitor")
CONFIG = Path("/etc/fedora-system-monitor/config.toml")
MARKER = ".internet-quality-revision"
ENV = {"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/"}
PREFIX = "src/fedora_system_monitor/capsules/"
FILES = ("operator_profile.py", "collectors/periodic.py", "config/__init__.py", "internet",
         "notifications/__init__.py", "reporting/__init__.py", "runtime/coordinator.py")
ENABLE = b"\n[internet_quality]\nenabled = true\ntelegram = true\nkuma = true\n"


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def git(*args):
    # The operator owns the checkout. Never read or run its Git configuration as root.
    cmd = ["/usr/bin/git", "-C", str(ROOT), *args]
    if os.geteuid() == 0:
        require(os.environ.get("SUDO_UID") == str(ROOT.stat().st_uid) and ROOT.stat().st_uid,
                "Invoke from the operator's own checkout using sudo")
        cmd = ["/usr/bin/runuser", "-u", os.environ["SUDO_USER"], "--", *cmd]
    return subprocess.check_output(cmd, env=ENV)


def revision_patch(revision):
    require(re.fullmatch("[0-9a-f]{40}", revision), "Supply the full tested Git revision")
    require(git("rev-parse", "HEAD").decode().strip() == revision, "HEAD changed")
    require(not git("status", "--porcelain"), "Checkout has local changes")
    patch = git("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color",
                "--src-prefix=a/", "--dst-prefix=b/", BASE, revision, "--",
                *(PREFIX + p for p in FILES))
    require(patch and b"deleted file mode" not in patch and b"120000\n" not in patch,
            "Unexpected upgrade patch")
    return patch


def check_db(settings):
    database = Path(settings["monitor"]["database_path"])
    with sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        require(db.execute("SELECT max(version) FROM schema_versions").fetchone()[0] == 8,
                "Requires an initialized FSM v8 database")
        require(db.execute("SELECT 1 FROM sqlite_master WHERE name='idx_metrics_name_time'").fetchone(),
                "Missing metrics index")
    db.close()


def validate(lib, config, *, enabled):
    # The live schema is unchanged. Perform actual write/integrity tests in memory only.
    test = """
import sys
sys.path.insert(0,sys.argv[1])
from fedora_system_monitor.capsules.config import load_config
from fedora_system_monitor.capsules.database import Database
from fedora_system_monitor.capsules.runtime import coordinator
cfg=load_config(sys.argv[2])
if sys.argv[3]=='True':
    from fedora_system_monitor.capsules.internet import delivery,collect,report
    if not all(cfg['internet_quality'][k] for k in ('enabled','telegram','kuma')):
        raise SystemExit('Missing activation')
    if not cfg['collection']['internet_check_enabled']:
        raise SystemExit('Internet checks disabled by operator')
with Database(':memory:') as db:
    if db.integrity_check()!=['ok'] or db.query('PRAGMA foreign_key_check'):
        raise SystemExit('SQLite preflight failed')
"""
    subprocess.run(["/usr/bin/python3", "-IB", "-c", test, str(lib), str(config), str(enabled)],
                   env=ENV, check=True, timeout=30)


def digest(lib):
    result = hashlib.sha256()
    for path in sorted(lib.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and path.name != MARKER:
            result.update(str(path.relative_to(lib)).encode() + b"\0")
            result.update(hashlib.sha256(path.read_bytes()).digest())
    return result.hexdigest()


def prepare(lib, config, stage, new_config, revision, patch):
    require(not (lib / MARKER).exists(), "Already deployed. Verify or roll back the existing upgrade")
    original = config.read_bytes()
    require("internet_quality" not in tomllib.loads(original.decode()), "Preserve existing operator policy")
    require(not stage.exists() and not new_config.exists(), "Existing backup or stage. Inspect before retrying")
    shutil.copytree(lib, stage, ignore=shutil.ignore_patterns("__pycache__"))
    subprocess.run(["/usr/bin/git", "apply", "--no-index", "--whitespace=error", "-p2", "-"],
                   cwd=stage, env=ENV, input=patch, check=True)
    for path in stage.rglob("*"):
        require(not path.is_symlink(), "Unexpected symbolic link")
        if path.is_dir():
            path.chmod(0o755)
        elif path.suffix == ".py":
            path.chmod(0o644)
    new_config.write_bytes(original + ENABLE)
    new_config.chmod(0o640)
    if os.geteuid() == 0:
        os.chown(new_config, 0, config.stat().st_gid)
    (stage / MARKER).write_text(f"{revision}\n{digest(stage)}\n{digest(lib)}\n")
    (stage / MARKER).chmod(0o644)
    validate(stage, new_config, enabled=True)
    require(config.read_bytes() == original, "Configuration changed during staging")


def exchange(left, right):
    subprocess.run(["/usr/bin/mv", "--exchange", "--no-copy", "-T", str(left), str(right)],
                   env=ENV, check=True)


def switch(lib, config, stage, other_config, revision, *, rollback):
    current, old = (lib, stage) if rollback else (stage, lib)
    updated, original = (config, other_config) if rollback else (other_config, config)
    require((current / MARKER).read_text().splitlines() == [revision, digest(current), digest(old)],
            "Runtime changed. Refusing to overwrite later work")
    require(updated.read_bytes() == original.read_bytes() + ENABLE, "Configuration changed")
    pairs = [(lib, stage), (config, other_config)]
    if rollback:
        pairs.reverse()
    with ExitStack() as undo:
        for left, right in pairs:
            exchange(left, right)
            undo.callback(exchange, left, right)
        if lib == LIB:
            subprocess.run(["/usr/bin/restorecon", "-R", str(lib), str(config)], check=True, env=ENV)
        validate(lib, config, enabled=not rollback)
        undo.pop_all()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("check", "install", "rollback"))
    parser.add_argument("revision")
    args = parser.parse_args()
    revision = args.revision
    require(re.fullmatch("[0-9a-f]{40}", revision), "Invalid revision")
    os.umask(0o027)
    for path in (CONFIG, LIB, *LIB.rglob("*")):
        require(not path.is_symlink() and path.stat().st_uid == 0 and not path.stat().st_mode & 0o022,
                "Unsafe installed files")
    settings = tomllib.loads(CONFIG.read_text())
    check_db(settings)
    rollback = args.operation == "rollback"
    patch = None if rollback else revision_patch(revision)
    if args.operation == "check":
        require(os.geteuid() != 0, "Run the rehearsal as the operator")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            lib, config = root / "lib", root / "config"
            shutil.copytree(LIB, lib, ignore=shutil.ignore_patterns("__pycache__"))
            config.write_bytes(CONFIG.read_bytes())
            paths = lib, config, root / "previous", root / "backup", revision
            prepare(*paths, patch)
            switch(*paths, rollback=False)
            switch(*paths, rollback=True)
            require(config.read_bytes() == CONFIG.read_bytes() and digest(lib) == digest(LIB),
                    "Rollback mismatch")
        print(f"FSM v8 installation and rollback rehearsal passed for {revision}")
        return
    require(os.geteuid() == 0, "Use sudo in an authorized terminal")
    stage = LIB.with_name(".fsm-before-internet-" + revision[:12])
    other_config = CONFIG.with_name("config.toml.before-internet-" + revision[:12])
    if not rollback:
        prepare(LIB, CONFIG, stage, other_config, revision, patch)
    with ExitStack() as locks:
        for suffix in (".slow", ".minute"):
            lock = locks.enter_context(open(settings["monitor"]["lock_path"] + suffix, "a"))
            fcntl.flock(lock, fcntl.LOCK_EX)
        switch(LIB, CONFIG, stage, other_config, revision, rollback=rollback)
    print(f"FSM {args.operation} OK {revision}. Runtime and configuration retained for reversal.")


if __name__ == "__main__":
    main()
