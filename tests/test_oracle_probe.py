from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


spec = importlib.util.spec_from_file_location("oracle_probe", Path(__file__).resolve().parents[1] / "tools/oracle_probe.py")
assert spec and spec.loader
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class OracleProbeTests(unittest.TestCase):
    def test_receipt_requires_owner_completion_even_after_a_fresh_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "example.receipt"
            def read(now=2000):
                return probe.check_job_receipt(root, "example", 150, now)[0]

            self.assertFalse(read())
            path.write_bytes(b"ok 1850\n")
            path.chmod(0o600)
            self.assertTrue(read())
            path.touch()
            self.assertFalse(read(2001))
            self.assertFalse(read(1849))
            for content in (b"failed\n", b"", b"ok 1990\nextra", b"ok nan\n",
                            b"ok 0\n", b"ok 1900.1\n", b"ok 1900\n" + b"x" * 1000):
                with self.subTest(content=content[:15]):
                    path.write_bytes(content)
                    self.assertFalse(read())

    def test_receipt_rejects_unsafe_files_and_names(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "example.receipt"
            path.write_bytes(b"ok 1900\n")
            path.chmod(0o644)
            self.assertFalse(probe.check_job_receipt(root, "example", 150, 2000)[0])
            path.chmod(0o600)
            with mock.patch.object(probe.os, "geteuid", return_value=os.geteuid() + 1):
                self.assertFalse(probe.check_job_receipt(root, "example", 150, 2000)[0])
            (root / "alias.receipt").symlink_to(path)
            os.mkfifo(root / "pipe.receipt", 0o600)
            for name in ("alias", "pipe", "./example", "../example"):
                self.assertFalse(probe.check_job_receipt(root, name, 150, 2000)[0])
            os.link(path, root / "copy")
            self.assertFalse(probe.check_job_receipt(root, "example", 150, 2000)[0])

    def test_migrated_import_ignores_retired_unit_and_isolates_missing_receipt(self) -> None:
        source = Path(__file__).resolve().parents[1] / "config" / "oracle-probe.json"
        targets = {t["key"]: t for t in json.loads(source.read_text())["targets"]}
        job = targets["oracle_workflowy_import"]
        self.assertEqual(job["kind"], "job_receipt")
        self.assertEqual(job["freshness_seconds"], 129600)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "config.json"
            config.write_text(json.dumps({"targets": [job, targets["oracle_datasette_api"]]}))
            (root / "oracle_push.toml").write_text(
                '[push]\noracle_workflowy_import = "fake-job"\noracle_datasette_api = "fake-http"\n'
            )
            state = root / "state.json"
            state.write_text(json.dumps({"job:workflowy-import.service": {"last_success_wall": 200000}}))
            with (
                mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(root)}),
                mock.patch.object(probe, "systemd_properties", side_effect=AssertionError),
                mock.patch.object(probe.time, "time", return_value=200000),
                mock.patch.object(probe, "check_http", return_value=(True, "ok")),
                mock.patch.object(probe, "push") as push,
            ):
                result = probe.run(config, state)
                self.assertEqual([r["healthy"] for r in result["results"]], [False, True])
                path = root / "fedora-workflowy-import.receipt"
                path.write_bytes(b"ok 199990\n")
                path.chmod(0o600)
                result = probe.run(config, state)
                self.assertEqual([r["healthy"] for r in result["results"]], [True, True])
                self.assertTrue(any(c.args[:2] == ("fake-job", True) and "age=10s" in c.args[2]
                                    for c in push.call_args_list))

    def test_backup_job_requires_success_and_freshness(self) -> None:
        properties = {"Result": "success", "ExecMainStatus": "0", "ExecMainExitTimestampMonotonic": "900000000"}
        state = {}
        with mock.patch.object(probe, "systemd_properties", return_value=properties):
            self.assertTrue(probe.check_job("oracle-backup.service", 150, 1000, 2000, state)[0])
            self.assertFalse(probe.check_job("oracle-backup.service", 50, 1000, 2000, state)[0])
            properties["ExecMainExitTimestampMonotonic"] = "0"
            self.assertTrue(probe.check_job("oracle-backup.service", 150, 1050, 2050, state)[0])
            self.assertFalse(probe.check_job("oracle-backup.service", 150, 200, 2200, state)[0])
        properties["Result"] = "exit-code"
        with mock.patch.object(probe, "systemd_properties", return_value=properties):
            self.assertFalse(probe.check_job("oracle-backup.service", 150, 1000, 2050, state)[0])

    def test_daemon_restart_loop_is_independent_of_active_state(self) -> None:
        state = {"datasette.service": {"restart_count": 1, "restart_events": []}}
        properties = {"ActiveState": "active", "SubState": "running", "NRestarts": "4"}
        with mock.patch.object(probe, "systemd_properties", return_value=properties):
            self.assertFalse(probe.check_daemon("datasette.service", 1000, state)[0])

    def test_run_pushes_each_probe_with_correlation_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "config.json"
            config.write_text(json.dumps({"targets": [{"key": "api", "kind": "http", "url": "http://127.0.0.1:8002/-/versions.json"}]}))
            (root / "oracle_push.toml").write_text('[push]\napi = "http://127.0.0.1:3002/api/push/fake"\n')
            with (
                mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(root)}),
                mock.patch.object(probe, "check_http", return_value=(True, "HTTP API status=200")),
                mock.patch.object(probe, "push") as push,
            ):
                result = probe.run(config, root / "state.json")
            self.assertTrue(result["results"][0]["healthy"])
            self.assertIn("run_id=", push.call_args.args[2])

    def test_delivery_failure_does_not_log_or_expose_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "config.json"
            config.write_text(json.dumps({"targets": [{"key": "api", "kind": "http", "url": "http://127.0.0.1:8002/-/versions.json"}]}))
            (root / "oracle_push.toml").write_text('[push]\napi = "http://127.0.0.1:3002/api/push/private"\n')
            with (
                mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(root)}),
                mock.patch.object(probe, "check_http", return_value=(True, "HTTP API status=200")),
                mock.patch.object(probe, "push", side_effect=OSError("transport failed")),
            ):
                result = probe.run(config, root / "state.json")
            self.assertFalse(result["results"][0]["delivered"])
            self.assertNotIn("private", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
