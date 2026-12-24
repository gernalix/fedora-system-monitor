"""Synthetic installation, device and configuration tests. No host services."""

from __future__ import annotations

import os
from pathlib import Path
import re
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fedora_system_monitor.capsules import device_settings, event_jobs
from fedora_system_monitor.capsules.config import ConfigError, load_config
from fedora_system_monitor.capsules.operator_profile import OPERATOR_HOME

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = runpy.run_path(str(ROOT / "scripts/render_installation.py"))
VOLUME = "00000000-0000-4000-8000-000000000075"


class PrivateInstallationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_inactive_git_compatibility_and_local_defaults(self):
        config = load_config(ROOT / "config/fedora-system-monitor.toml")
        ctx = config["context"]
        self.assertEqual(Path(ctx["activitywatch_data_path"]),
                         OPERATOR_HOME / ".local/share/activity-watch-data/current")
        self.assertEqual(Path(ctx["output_directory"]),
                         OPERATOR_HOME / ".local/share/fedora-system-monitor/context")
        self.assertFalse(ctx["git_push"])
        self.assertFalse(config["storage"]["known_labels"])
        legacy = self.root / "legacy.toml"
        legacy.write_text('[context]\ngit_push = false\nexpected_repository = "retired"\n')
        self.assertFalse(load_config(legacy)["context"]["git_push"])
        legacy.write_text("[context]\ngit_push = true\n")
        with self.assertRaises(ConfigError):
            load_config(legacy)

    def test_synthetic_operator_binding_and_offline_units(self):
        account = SimpleNamespace(pw_name="demo", pw_uid=1001, pw_gid=1002, pw_dir=str(self.root))
        group = SimpleNamespace(gr_name="private-readers", gr_mem=["demo"])
        with patch("pwd.getpwnam", return_value=account), patch("grp.getgrgid", return_value=group), \
                patch("pwd.getpwall", return_value=[account]), patch("pathlib.Path.stat",
                    autospec=True, side_effect=self._stat_for_account()):
            name, reader, home = SCRIPT["select_operator"](self.root / "new.toml", "demo")
        self.assertEqual((name, reader, home), ("demo", "private-readers", self.root))
        SCRIPT["render"](ROOT, self.root, name, reader, home)
        self.assertEqual(load_config(self.root / "config.toml")["monitor"]["operator_user"], name)
        for unit in (self.root / "systemd").iterdir():
            self.assertNotRegex(unit.read_text(), r"@[A-Z_]+@")
        ctx = (self.root / "systemd/fedora-system-monitor-context.service").read_text()
        for value in ("PrivateNetwork=yes", "UMask=0077", "User=demo", "Group=private-readers",
                      "context sync --no-push", "RestrictAddressFamilies=AF_UNIX",
                      f"ReadWritePaths={home}/.local/share/fedora-system-monitor/context",
                      f"ConditionPathExists={home}/.local/share/activity-watch-data/current/metadata/buckets.json"):
            self.assertIn(value, ctx)
        self.assertNotIn("AF_INET", ctx)
        self.assertNotIn("/projects/", "\n".join(
            line for line in ctx.splitlines() if not line.startswith("Documentation=")
        ))

    def _stat_for_account(self):
        real = Path.stat

        def fake(path, *args, **kwargs):
            info = real(path, *args, **kwargs)
            if path == self.root:
                return SimpleNamespace(st_mode=info.st_mode, st_uid=1001)
            return info

        return fake

    def test_reject_unsafe_operator_and_unit_substitution(self):
        for name in ("", "user%h", "user\nExecStart=/bin/false", "-bad"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                SCRIPT["select_operator"](self.root / "new.toml", name)
        group = SimpleNamespace(gr_name="readers", gr_mem=[])
        for uid, home in ((0, "/root"), (1001, "/srv/demo%h"), (1001, "/srv/a/../demo")):
            account = SimpleNamespace(pw_name="demo", pw_uid=uid, pw_gid=20, pw_dir=home)
            with patch("pwd.getpwnam", return_value=account), patch("grp.getgrgid", return_value=group), \
                    self.assertRaises(ValueError):
                SCRIPT["select_operator"](self.root / "new.toml", "demo")

    def test_embedded_python_is_valid_and_unit_installers_render(self):
        shell = (ROOT / "scripts/install.sh").read_text()
        blocks = re.findall(r"<<'(PY[A-Z]*)'\n(.*?)\n\1\n", shell, re.S)
        self.assertGreaterEqual(len(blocks), 3)
        for name, body in blocks:
            compile(body, name, "exec")
        for script in ("install.sh", "deploy-runtime.sh", "deploy-systemd-unit.sh"):
            body = (ROOT / "scripts" / script).read_text()
            self.assertIn("render_installation.py", body)
            self.assertIn("$RENDERED", body)
            self.assertNotIn("projects/fedora-context-data", body)
        self.assertNotIn("KUMA_CREDENTIALS=", shell)

    def test_one_way_private_import_preserves_device(self):
        path = self.root / "private/private-settings.sqlite"
        old = self.root / "previous.py"
        old.write_text('raise RuntimeError("never execute")\n'
                       f'T7_UUID_LINK = Path("/dev/disk/by-uuid/{VOLUME}")\n')
        before = old.read_bytes()
        device_settings.import_previous(old, path)
        self.assertEqual(device_settings.backup_device(path), Path("/dev/disk/by-uuid") / VOLUME)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        digest = path.read_bytes()
        device_settings.import_previous(old, path)
        with self.assertRaises(ValueError):
            device_settings.initialize(VOLUME[:-1] + "7", path)
        self.assertEqual(before, old.read_bytes())
        self.assertEqual(digest, path.read_bytes())

    def test_no_default_or_insecure_device_assignment(self):
        path = self.root / "private/private-settings.sqlite"
        for value in ("", "../../device", VOLUME + "/../test"):
            with self.assertRaises(ValueError):
                device_settings.initialize(value, path)
        self.assertFalse(path.exists())
        with patch.object(event_jobs, "backup_device", side_effect=FileNotFoundError), \
                patch.object(event_jobs, "_backup_unit") as probe:
            self.assertFalse(event_jobs.t7_backup_health()[0])
            probe.assert_not_called()
        device_settings.initialize(VOLUME, path)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            device_settings.backup_device(path)
        path.chmod(0o600)
        os.link(path, self.root / "alias")
        with self.assertRaises(ValueError):
            device_settings.backup_device(path)

    def test_no_device_database_inside_a_worktree_or_through_a_link(self):
        code = self.root / "checkout"
        code.mkdir(mode=0o700)
        (code / ".git").write_text("gitdir: demo")
        link = self.root / "link"
        link.symlink_to(code, target_is_directory=True)
        for folder in (code, link):
            with self.assertRaises(ValueError):
                device_settings.initialize(VOLUME, folder / "settings.sqlite")
        self.assertFalse((code / "settings.sqlite").exists())
