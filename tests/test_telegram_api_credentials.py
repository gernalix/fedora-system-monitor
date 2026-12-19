import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("telegram_api_credentials", Path(__file__).resolve().parents[1] / "scripts/telegram_api_credentials.py")
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)


class VaultApiTest(unittest.TestCase):
    def test_isolated_launchers_load_the_sibling_reader_with_safe_path(self):
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            program = home / ".local/bin/op-credential"
            program.parent.mkdir(parents=True)
            program.write_text('#!/bin/sh\necho called >> "$HOME/calls"\nexit 78\n')
            program.chmod(0o700)
            config = home / "collector.env"
            config.write_text("SESSION_FILE=unused\n")
            config.chmod(0o600)
            shutil.copyfile(scripts / "telegram_api_credentials.py", home / "telegram_api_credentials.py")
            for name in ("telegram_history_collector.py", "telegram_autodelete_archiver.py"):
                with self.subTest(script=name):
                    shutil.copyfile(scripts / name, home / name)
                    result = subprocess.run(
                        ["/usr/bin/python3", "-S", "-P", "-B", str(home / name),
                         "sync", "--config", str(config)], cwd=tmp, capture_output=True,
                        env={"HOME": tmp, "PATH": "/usr/bin:/bin", "PYTHONPATH": str(home / "packages")},
                        text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("RuntimeError", result.stderr)
                    self.assertEqual((home / "calls").read_text(), "called\n")
                    (home / "calls").unlink()

    def test_both_installers_provide_the_reader_under_shared_locks(self):
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        for component in ("history", "autodelete"):
            install = (scripts / f"install-telegram-{component}-runtime.sh").read_text()
            self.assertIn('scripts/install-telegram-packages.sh', install)
        common = (scripts / "install-telegram-packages.sh").read_text()
        self.assertLess(common.index("flock -n -E 75 9"), common.index("scripts/telegram_api_credentials.py"))
        self.assertIn('"$runtime/telegram_api_credentials.py"', common)

    def test_vault_overrides_legacy_pair_and_preserves_session_reference(self):
        result = subprocess.CompletedProcess([], 0, '{"TELEGRAM_API_ID":"123","TELEGRAM_API_HASH":"new"}', '')
        with patch.object(api.subprocess, "run", return_value=result) as run:
            actual = api.with_vault_api({"TELEGRAM_API_ID":"1", "TELEGRAM_API_HASH":"old", "SESSION_FILE":"untouched"})
        self.assertEqual(actual, {"TELEGRAM_API_ID":"123", "TELEGRAM_API_HASH":"new", "SESSION_FILE":"untouched"})
        run.assert_called_once()
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:10], [str(Path.home() / ".local/bin/op-credential"),
                                    "--ref","FEDORA_TELEGRAM_API_ENV","--var","TELEGRAM_API_ID",
                                    "--var","TELEGRAM_API_HASH","--","/usr/bin/python3","-IBS"])
        self.assertEqual(run.call_args.kwargs['stderr'], subprocess.DEVNULL)
        self.assertNotIn("TELEGRAM_API_ID", run.call_args.kwargs["env"])
        self.assertNotIn("OP_SERVICE_ACCOUNT_TOKEN", run.call_args.kwargs["env"])

    def test_failure_never_uses_legacy_values_or_echoes_diagnostic(self):
        result = subprocess.CompletedProcess([], 1, 'sensitive', 'sensitive')
        with patch.object(api.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(RuntimeError, "^Telegram API credentials unavailable from 1Password without local fallback$"):
                api.with_vault_api({"TELEGRAM_API_HASH":"old"})

    def test_missing_and_invalid_fields_rejected(self):
        for data in ('{}', 'null', '[]', 'not json', '[' * 2000, '{"TELEGRAM_API_ID":"abc","TELEGRAM_API_HASH":"hash"}'):
            with self.subTest(data=data), patch.object(api.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, data, '')):
                with self.assertRaises(RuntimeError):
                    api.with_vault_api({})

    def test_service_templates_keep_vault_scope_and_order(self):
        units = Path(__file__).resolve().parents[1] / "systemd"
        for unit in ("telegram-autodelete-archive.service", "telegram-notification-history.service"):
            archive = (units / unit).read_text()
            self.assertIn("ProtectSystem=strict", archive)
            self.assertIn("ProtectHome=read-only", archive)
            self.assertEqual([line for line in archive.splitlines()
                              if line.startswith("ReadWritePaths=") and "%t" in line],
                             ["ReadWritePaths=%t/1password-workflows"])
        watch = (units / "telegram-read-receipt-watch.service").read_text()
        self.assertIn("ConditionPathExists=", watch)
        self.assertNotIn("ReadWritePaths=%t", watch)
        self.assertEqual(watch.count("/op-credential --ref "), 2)
        self.assertIn("--ref FEDORA_TELEGRAM_API_ENV --var TELEGRAM_API_ID --var TELEGRAM_API_HASH", watch)
        self.assertIn("--ref FEDORA_TELEGRAM_ENV --var TELEGRAM_BOT_TOKEN --var TELEGRAM_INSERT_BOT_ALLOWED_USER_ID", watch)
        self.assertLess(watch.index("session.lock"), watch.index("/op-credential"))
        producer = (units / "fedora-system-monitor-oracle-credentials.service").read_text()
        self.assertIn("ExecStart=/usr/local/sbin/op-files --ref ORACLE_SYSTEM_MONITOR_PROBE_ENV "
                      "--file oracle_push_toml=ORACLE_PUSH_TOML_BASE64", producer)
        probe = (units / "fedora-system-monitor-oracle-probe.service").read_text()
        name = "fedora-system-monitor-oracle-credentials.service"
        self.assertIn("Requires=" + name, probe)
        self.assertIn("After=network-online.target " + name, probe)
        self.assertIn("LoadCredential=oracle_push.toml:/run/", probe)
