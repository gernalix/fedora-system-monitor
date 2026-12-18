from __future__ import annotations

import io
import json
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fedora_system_monitor.app import main
from fedora_system_monitor.capsules.runtime.coordinator import (
    _backfill,
    _derived_recoveries,
    _hook_command,
    _latest_collector_run_id,
    _persist_signals,
    _record_daily_phase,
    _run_isolated_scope,
    _run_scope,
    _subprocess_diagnostics,
)
from fedora_system_monitor.capsules.alerting import AlertSignal
from fedora_system_monitor.capsules.collectors import CollectionResult
from fedora_system_monitor.capsules.command import CommandResult
from fedora_system_monitor.capsules.config import load_config
from fedora_system_monitor.capsules.database import Database, SCHEMA_VERSION
from fedora_system_monitor.capsules.notifications import NotificationResult


class AppTests(unittest.TestCase):
    config = Path(__file__).resolve().parents[1] / "config/fedora-system-monitor.toml"

    def test_fast_journal_keeps_complete_sanitized_receipt_on_one_line(self) -> None:
        module = "fedora_system_monitor.capsules.runtime.coordinator"
        receipt = {"results": [{"scope": "minute", "outcome": "partial", "errors": ["first\nsecond"]}],
                   "heartbeats": [{"attempted": True, "delivered": False, "status": "failed",
                                   "error": "Bearer example"}]}
        with tempfile.TemporaryDirectory() as temp, patch(module + "._collect_command", return_value=receipt):
            def run(scope, journal, *flags):
                output = io.StringIO()
                with patch(module + "._stdout_is_journal", return_value=journal), redirect_stdout(output):
                    rc = main(["--config", str(self.config), "--database", str(Path(temp) / "db"),
                               "collect", scope, *flags])
                self.assertEqual(rc, 0)
                return output.getvalue()

            compact = run("fast", True)
            self.assertEqual(len(compact.splitlines()), 1)
            decoded = json.loads(compact)
            self.assertEqual(decoded["results"], receipt["results"])
            self.assertEqual(decoded["heartbeats"], [{**receipt["heartbeats"][0], "error": "Bearer [REDACTED]"}])
            explicit = run("fast", True, "--json")
            self.assertEqual(json.loads(explicit), json.loads(compact))
            self.assertGreater(len(explicit.splitlines()), 1)
            self.assertEqual(run("fast", False), run("minute", True))

    def test_kuma_runtime_cli_is_read_only_and_non_secret(self) -> None:
        output = io.StringIO()
        descriptor = {
            "ssh_helper": "/home/daniele/projects/vm_oracle/scripts/oracle_ssh.sh",
            "runtime": "docker",
            "instance": "uptime-kuma",
            "container_id": "abc123",
            "image": "louislam/uptime-kuma:2.4.0",
            "status": "running",
            "compose_directory": "/srv/kuma-compose",
            "data_directory": "/srv/kuma-data",
            "database_path": "/srv/kuma-data/kuma.db",
            "backup_directory": "/srv/kuma-data",
            "backup_path_template": "/srv/kuma-data/kuma.db.backup-<UTC_TIMESTAMP>",
        }
        with patch(
            "fedora_system_monitor.capsules.runtime.coordinator.runtime_descriptor",
            return_value=descriptor,
        ), redirect_stdout(output):
            result = main(["--config", str(self.config), "kuma-runtime", "--json"])
        self.assertEqual(result, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(
            payload["ssh_helper"],
            "/home/daniele/projects/vm_oracle/scripts/oracle_ssh.sh",
        )
        self.assertEqual(payload["database_path"], "/srv/kuma-data/kuma.db")
        self.assertEqual(
            payload["backup_path_template"],
            "/srv/kuma-data/kuma.db.backup-<UTC_TIMESTAMP>",
        )

    def test_db_check_and_read_only_status(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "monitor.sqlite3"
            output = io.StringIO()
            with redirect_stdout(output):
                result = main(["--config", str(self.config), "--database", str(database), "db-check", "--json"])
            self.assertEqual(result, 0)
            self.assertTrue(json.loads(output.getvalue())["ok"])
            database.chmod(0o440)
            output = io.StringIO()
            with redirect_stdout(output):
                result = main(["--config", str(self.config), "--database", str(database), "status", "--json"])
            self.assertEqual(result, 0)
            self.assertEqual(json.loads(output.getvalue())["schema_version"], SCHEMA_VERSION)

    def test_daily_worker_receipt_preserves_full_result_and_diagnostics(self) -> None:
        summary = {"day": "2026-11-27", "health": "attention", "active_alerts": 2,
                   "current": [{"device_id": "fixture"}], "event_counts": [{"count": 42}]}
        phases = [{"phase": "backup_copy", "wall_ms": 24, "memory_before": {}, "memory_after": {}}]
        stored = {"scope": "daily", "outcome": "partial", "errors": ["fixture"],
                  "maintenance": {"summary": summary, "db_check": {"ok": True}, "resource_phases": phases}}
        with tempfile.TemporaryDirectory() as temp:
            for compact in (False, True):
                output = io.StringIO()
                args = ["--config", str(self.config), "--database", str(Path(temp) / "db"),
                        "collect-worker", "daily", "--json"]
                if compact:
                    args.append("--journal-receipt")
                with patch("fedora_system_monitor.capsules.runtime.coordinator._run_scope", return_value=stored), redirect_stdout(output):
                    self.assertEqual(main(args), 0)
                result = json.loads(output.getvalue())
                if compact:
                    self.assertEqual(result["maintenance"]["summary"], {
                        "day": "2026-11-27", "health": "attention", "active_alerts": 2,
                        "current_series": 1, "event_groups": 1})
                    self.assertEqual(result["errors"], ["fixture"])
                    self.assertEqual(result["maintenance"]["db_check"], {"ok": True})
                    self.assertEqual(result["maintenance"]["resource_phases"], phases)
                else:
                    self.assertEqual(result, stored)
        self.assertEqual(summary["current"], [{"device_id": "fixture"}])

    def test_daily_phase_markers_fit_the_worker_failure_receipt(self) -> None:
        phases = []
        names = ("summary", "backup_copy", "backup_prefetch", "backup_integrity",
                 "retention", "summary_index", "live_integrity")
        with self.assertLogs("fedora-system-monitor", level="INFO") as captured:
            for name in names:
                with _record_daily_phase(phases, name):
                    self.assertEqual(json.loads(captured.records[-1].getMessage()),
                                     {"event": "daily_begin", "phase": name})
        # A killed worker never emits the closing marker for its last phase.
        stderr = "\n".join(record.getMessage() for record in captured.records[:-1])
        receipt = _subprocess_diagnostics(CommandResult((), 124, "", stderr, 1200000, timed_out=True))
        self.assertEqual(receipt["stderr"], stderr)
        self.assertEqual(json.loads(stderr.splitlines()[-1])["phase"], "live_integrity")
        self.assertEqual([p["phase"] for p in phases], list(names))

    def test_daily_records_full_integrity_result_and_validates_backup(self) -> None:
        module = "fedora_system_monitor.capsules.runtime.coordinator"
        with tempfile.TemporaryDirectory() as temp:
            config = load_config(None)
            backups = Path(temp) / "backups"
            config["monitor"]["backup_directory"] = str(backups)
            db = Database(Path(temp) / "db")
            self.addCleanup(db.close)
            with patch(module + ".collect_scope", return_value=CollectionResult("daily")), patch.object(
                db, "integrity_check", wraps=db.integrity_check,
            ) as integrity:
                result = _run_scope("daily", config, db)
            integrity.assert_called_once_with()
            self.assertTrue(result["maintenance"]["db_check"]["ok"])
            self.assertIn("backup_integrity", [phase["phase"] for phase in result["maintenance"]["resource_phases"]])
            self.assertTrue((backups / result["maintenance"]["backup"]).is_file())
            metrics = db.query("SELECT value, details_json FROM periodic_metrics WHERE name='database_integrity_ok'")
            self.assertEqual(len(metrics), 1)
            self.assertEqual(metrics[0]["value"], 1)
            self.assertEqual(json.loads(metrics[0]["details_json"]), {"quick": False, "problem_count": 0})

    def test_daily_preserves_integrity_observation_when_backup_fails(self) -> None:
        module = "fedora_system_monitor.capsules.runtime.coordinator"
        with tempfile.TemporaryDirectory() as temp:
            config = load_config(None)
            config["monitor"]["backup_directory"] = str(Path(temp) / "backups")
            db = Database(Path(temp) / "db")
            self.addCleanup(db.close)
            with patch(module + ".collect_scope", return_value=CollectionResult("daily")), patch.object(
                db, "backup", side_effect=OSError("backup failed"),
            ), patch.object(db, "integrity_check", wraps=db.integrity_check) as integrity:
                with self.assertRaisesRegex(OSError, "backup failed"):
                    _run_scope("daily", config, db)
            integrity.assert_called_once_with(quick=True)
            run = db.query("SELECT outcome, error_message FROM collector_runs")[0]
            self.assertEqual(run, {"outcome": "error", "error_message": "backup failed"})
            metrics = db.query("SELECT value, details_json FROM periodic_metrics WHERE name='database_integrity_ok'")
            self.assertEqual(len(metrics), 1)
            self.assertEqual(json.loads(metrics[0]["details_json"]), {"quick": True, "problem_count": 0})

    def test_daily_coordinator_requests_receipt_only_for_text_journal(self) -> None:
        module = "fedora_system_monitor.capsules.runtime.coordinator"
        reply = CommandResult((), 0, '{"scope":"daily","outcome":"ok"}', "", 1)
        with tempfile.TemporaryDirectory() as temp:
            db = Database(Path(temp) / "db")
            try:
                for journal, as_json in ((False, False), (True, False), (True, True)):
                    with patch(module + "._stdout_is_journal", return_value=journal), patch(module + ".run_command", return_value=reply) as runner:
                        _run_isolated_scope(Namespace(config=self.config, json=as_json), "daily", {}, db)
                    self.assertEqual("--journal-receipt" in runner.call_args.args[0], journal and not as_json)
            finally:
                db.close()

    def test_collect_worker_persists_fixture_minute_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "monitor.sqlite3"
            output = io.StringIO()
            from fedora_system_monitor.capsules.collectors.model import CollectionResult, record
            fixture = CollectionResult("minute", metrics=[
                record(60,"memory","memory.used_percent",10,"percent",source="fixture"),
                *[record(60,"system",f"fixture.{i}",i,"count",source="fixture") for i in range(6)]])
            with patch("fedora_system_monitor.capsules.runtime.coordinator.collect_scope", return_value=fixture), redirect_stdout(output):
                result = main(
                    [
                        "--config",
                        str(self.config),
                        "--database",
                        str(database),
                        "collect-worker",
                        "minute",
                        "--json",
                    ]
                )
            self.assertEqual(result, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["scope"], "minute")
            self.assertGreater(payload["metrics"], 5)
            db = Database(database)
            try:
                names = {row["name"] for row in db.query("SELECT DISTINCT name FROM periodic_metrics")}
            finally:
                db.close()
            self.assertIn("memory.used_percent", names)

    def test_isolated_scope_uses_new_persisted_partial_result(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "monitor.sqlite3"
            db = Database(database)

            def fake_run_command(*_: object, **__: object) -> CommandResult:
                db.record_collector_run(
                    "daily",
                    cadence_seconds=86400,
                    outcome="partial",
                    metrics_inserted=33,
                    events_inserted=0,
                    error_message="dnf updates: command exited with status 1",
                    details={
                        "collector_duration_ms": 20094,
                        "errors": ["dnf updates: command exited with status 1"],
                        "hardware_inventory": 17,
                        "software_inventory": 0,
                        "alert_transitions": 0,
                        "maintenance": {"db_check": {"ok": True}},
                    },
                )
                return CommandResult((), 1, "", "", 41000)

            try:
                with patch("fedora_system_monitor.capsules.runtime.coordinator.run_command", fake_run_command):
                    payload = _run_isolated_scope(Namespace(config=self.config), "daily", {}, db)
                rows = db.query("SELECT outcome FROM collector_runs ORDER BY id")
            finally:
                db.close()

            self.assertEqual(payload["outcome"], "partial")
            self.assertEqual(payload["metrics"], 33)
            self.assertEqual(payload["hardware_inventory"], 17)
            self.assertEqual([row["outcome"] for row in rows], ["partial"])

    def test_recovery_uses_one_append_boundary_and_still_filters_by_scope(self):
        with Database(":memory:") as db:
            self.assertEqual(_latest_collector_run_id(db), 0)
            db.record_collector_run("minute", outcome="partial", metrics_inserted=3)
            other = db.start_collector_run("hourly")
            self.assertEqual(_latest_collector_run_id(db), other)

            def interrupted(*args, **kwargs):
                db.record_collector_run("minute", outcome="partial", metrics_inserted=7)
                db.record_collector_run("daily", outcome="ok", metrics_inserted=11)
                return CommandResult((), 1, "", "", 250)

            with patch("fedora_system_monitor.capsules.runtime.coordinator.run_command", interrupted):
                result = _run_isolated_scope(Namespace(config=self.config), "minute", {}, db)
            self.assertEqual((result["outcome"], result["metrics"]), ("partial", 7))

    def test_worker_timeout_updates_only_its_own_run_and_keeps_committed_counts(self):
        import os

        db = Database(":memory:")
        self.addCleanup(db.close)
        own = {"coordinator_pid": os.getpid()}
        old = db.start_collector_run("minute", details=own)
        ids = {}
        def timeout(*args, **kwargs):
            ids["other"] = db.start_collector_run("minute", details={"coordinator_pid": 0})
            ids["current"] = db.start_collector_run("minute", details=own)
            db.insert_metrics({"name": "test", "category": "system", "value": 1},
                              collector_run_id=ids["current"])
            db.insert_events({"name": "test", "category": "system", "source": "test"},
                             collector_run_id=ids["current"])
            return CommandResult((), 124, "", "", 45000, timed_out=True)

        with patch("fedora_system_monitor.capsules.runtime.coordinator.run_command", timeout):
            result = _run_isolated_scope(Namespace(config=self.config), "minute", {}, db)
        self.assertEqual((result["outcome"], result["metrics"], result["events"]), ("error", 1, 2))
        rows = db.query("SELECT id,outcome,metrics_inserted,events_inserted,details_json FROM collector_runs ORDER BY id")
        self.assertEqual([(r["id"], r["outcome"]) for r in rows],
                         [(old, "running"), (ids["other"], "running"), (ids["current"], "error")])
        self.assertEqual((rows[-1]["metrics_inserted"], rows[-1]["events_inserted"]), (1, 1))
        self.assertTrue(json.loads(rows[-1]["details_json"])["subprocess"]["timed_out"])
        self.assertEqual(len(db.query("SELECT id FROM periodic_metrics")), 1)

    def test_timeout_never_finishes_ambiguous_attempts(self):
        import os

        db = Database(":memory:")
        self.addCleanup(db.close)
        def timeout(*args, **kwargs):
            for _ in range(2):
                db.start_collector_run("minute", details={"coordinator_pid": os.getpid()})
            return CommandResult((), 124, "", "", 45000, timed_out=True)
        with patch("fedora_system_monitor.capsules.runtime.coordinator.run_command", timeout):
            result = _run_isolated_scope(Namespace(config=self.config), "minute", {}, db)
        self.assertEqual(result["outcome"], "error")
        self.assertEqual([r["outcome"] for r in db.query("SELECT outcome FROM collector_runs ORDER BY id")],
                         ["running", "running", "error"])

    def test_service_recovery_snapshot_requires_exact_identity_and_positive_state(self):
        db = Database(":memory:")
        self.addCleanup(db.close)
        for identity in ("user:a.service", "a.service", "b.service", "c.service"):
            db.open_alert_transition("service.active:" + identity, category="service", severity="critical",
                                     name="systemd_unit_failed", source="systemd", device_id=identity, message="test")
        metrics = [
            {"name": "service.active", "device_id": "user:a.service", "value": 1},
            {"name": "service.active", "device_id": "b.service", "value": 0,
             "details": {"successful_inactive_oneshot": True}},
            {"name": "service.active", "device_id": "c.service", "value": 0,
             "details": {"running_oneshot": True}},
            {"name": "service.active", "device_id": "other.service", "value": 1},
        ]
        with patch.object(db, "query", wraps=db.query) as query:
            closed = _derived_recoveries(db, [], metrics)
        self.assertEqual([(c.device_id, c.severity) for c in closed],
                         [("user:a.service", "critical"), ("b.service", "critical")])
        self.assertEqual(sum("service.active:" in call.args[0] for call in query.call_args_list), 1)

    def test_isolated_scope_does_not_reuse_old_persisted_result(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "monitor.sqlite3"
            db = Database(database)
            try:
                db.record_collector_run(
                    "daily",
                    cadence_seconds=86400,
                    outcome="partial",
                    metrics_inserted=33,
                    error_message="old partial",
                    details={"errors": ["old partial"]},
                )

                def fake_run_command(*_: object, **__: object) -> CommandResult:
                    return CommandResult((), 1, "", "new failure", 250)

                with patch("fedora_system_monitor.capsules.runtime.coordinator.run_command", fake_run_command):
                    payload = _run_isolated_scope(Namespace(config=self.config), "daily", {}, db)
                rows = db.query("SELECT outcome,metrics_inserted FROM collector_runs ORDER BY id")
            finally:
                db.close()

            self.assertEqual(payload["outcome"], "error")
            self.assertEqual(payload["metrics"], 0)
            self.assertEqual(
                [(row["outcome"], row["metrics_inserted"]) for row in rows],
                [("partial", 33), ("error", 0)],
            )

    def test_isolated_scope_records_subprocess_diagnostics_without_new_run(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "monitor.sqlite3"
            db = Database(database)
            try:
                def fake_run_command(*_: object, **__: object) -> CommandResult:
                    return CommandResult((), 2, "", "token=secret failed", 125, timed_out=True)

                with patch("fedora_system_monitor.capsules.runtime.coordinator.run_command", fake_run_command):
                    payload = _run_isolated_scope(Namespace(config=self.config), "weekly", {}, db)
                row = db.query("SELECT outcome,error_message,details_json FROM collector_runs ORDER BY id DESC LIMIT 1")[0]
            finally:
                db.close()

            details = json.loads(row["details_json"])
            self.assertEqual(payload["outcome"], "error")
            self.assertEqual(row["error_message"], "collector deadline exceeded")
            self.assertEqual(details["subprocess"]["returncode"], 2)
            self.assertTrue(details["subprocess"]["timed_out"])
            self.assertIn("[REDACTED]", details["subprocess"]["stderr"])

    def test_backfill_authenticates_sources_with_configured_operator(self):
        config = {"monitor": {"operator_user": "fixture-operator"}}
        entries = [
            {"SYSLOG_IDENTIFIER": "systemd", "_UID": "1001", "MESSAGE": "firewalld.service: Failed with result 'exit-code'."},
            {"SYSLOG_IDENTIFIER": "gnome-shell", "_UID": "1001", "_EXE": "/usr/bin/gnome-shell", "MESSAGE": "fatal error"},
            {"_UID": "1000", "_EXE": "/usr/bin/gnome-shell", "MESSAGE": "meta_window_actor assertion 'surface != NULL' failed"},
        ]
        result = CommandResult((), 0, "\n".join(json.dumps(entry) for entry in entries), "", 1)
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "monitor.sqlite3")
            with patch("fedora_system_monitor.capsules.runtime.coordinator.run_command", return_value=result) as command, patch("fedora_system_monitor.capsules.runtime.coordinator._persist_signals", return_value=[]), patch("fedora_system_monitor.capsules.journal_provenance.operator_uid", return_value=1000) as uid:
                report = _backfill(Namespace(since_hours=1), config, database)
                self.assertEqual(report["matched"], 1)
                self.assertEqual(report["inserted"], 1)
                uid.assert_called_with(config)
                self.assertIn("_EXE", command.call_args.args[0][4])
            database.close()

    def test_device_units_pass_literal_systemd_instance(self) -> None:
        unit_directory = Path(__file__).resolve().parents[1] / "systemd"
        for path in unit_directory.glob("fedora-system-monitor-device-*.service"):
            with self.subTest(unit=path.name):
                content = path.read_text(encoding="utf-8")
                self.assertIn("--device %i", content)
                self.assertNotIn("--device %I", content)

    def test_slow_down_notification_cannot_arrive_after_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database_path = Path(temp) / "monitor.sqlite3"
            config = {
                "monitor": {"lock_path": str(Path(temp) / "collector.lock")},
                "notifications": {"timeout_seconds": 1},
            }
            down_started = threading.Event()
            calls: list[str] = []

            def fake_notify(
                _: object,
                category: str,
                *,
                healthy: bool,
                message: str,
                ping_ms: int | None = None,
            ) -> NotificationResult:
                del message, ping_ms
                state = "up" if healthy else "down"
                if state == "down":
                    down_started.set()
                    time.sleep(0.15)
                calls.append(state)
                return NotificationResult("uptime-kuma", category, True, True, "delivered")

            active = AlertSignal(
                key="race-alert",
                category="system",
                name="race",
                severity="critical",
                active=True,
                message="race active",
                source="test",
            )
            recovery = AlertSignal(
                key="race-alert",
                category="system",
                name="race",
                severity="critical",
                active=False,
                message="race recovered",
                source="test",
            )

            def persist(signal: AlertSignal) -> None:
                database = Database(database_path)
                try:
                    _persist_signals(database, [signal], config)
                finally:
                    database.close()

            with patch("fedora_system_monitor.capsules.runtime.coordinator.send_category_heartbeat", side_effect=fake_notify):
                with ThreadPoolExecutor(max_workers=2) as executor:
                    first = executor.submit(persist, active)
                    self.assertTrue(down_started.wait(2))
                    second = executor.submit(persist, recovery)
                    first.result(3)
                    second.result(3)

            self.assertEqual(calls, ["down", "up"])

    def test_remove_waits_for_concurrent_add_identity_cache(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "monitor.sqlite3"
            config = {
                "monitor": {"lock_path": str(Path(temp) / "collector.lock")},
                "notifications": {"timeout_seconds": 0.1},
            }
            add = Namespace(
                hook_action="device-add",
                device="usb-special-2-1",
                only_if_stopping=False,
                interface="",
                action="",
            )
            remove = Namespace(
                hook_action="device-remove",
                device="usb-special-2-1",
                only_if_stopping=False,
                interface="",
                action="",
            )

            def properties(_: str) -> dict[str, str]:
                time.sleep(0.12)
                return {
                    "DEVPATH": "/devices/usb-special-2-1",
                    "SUBSYSTEM": "usb",
                    "ID_SERIAL_SHORT": "stable-test-serial",
                }

            def invoke(arguments: Namespace) -> None:
                database = Database(path)
                try:
                    _hook_command(arguments, config, database)
                finally:
                    database.close()

            with (
                patch("fedora_system_monitor.capsules.runtime.coordinator._udev_properties", side_effect=properties),
                patch("fedora_system_monitor.capsules.runtime.coordinator.send_category_heartbeat"),
                ThreadPoolExecutor(max_workers=2) as executor,
            ):
                add_future = executor.submit(invoke, add)
                time.sleep(0.01)
                remove_future = executor.submit(invoke, remove)
                add_future.result(3)
                remove_future.result(3)

            database = Database(path)
            try:
                row = database.query(
                    "SELECT device_id FROM events WHERE name='device_disconnected'"
                )[0]
                self.assertTrue(row["device_id"].startswith("serial-sha256:"))
            finally:
                database.close()

    def test_clean_journal_window_recovers_stale_io_alert(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "monitor.sqlite3")
            try:
                database.open_alert_transition(
                    "event:kernel_io_error:disk",
                    category="storage",
                    name="kernel_io_error",
                    severity="critical",
                    source="kernel_journal",
                    device_id="disk",
                    message="I/O error",
                    occurred_at=datetime.now(timezone.utc) - timedelta(hours=1),
                )
                recoveries = _derived_recoveries(
                    database,
                    [],
                    scope="fifteen_minute",
                    collector_healthy=True,
                    config={"collection": {"journal_lookback_minutes": 20}},
                )
                self.assertEqual(len(recoveries), 1)
                self.assertFalse(recoveries[0].active)
            finally:
                database.close()

    def test_present_mount_recovers_unsafe_removal_alert(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "monitor.sqlite3")
            try:
                database.open_alert_transition(
                    "event:unsafe_device_removal:host",
                    category="hardware",
                    name="unsafe_device_removal",
                    severity="warning",
                    source="udisks2",
                    device_id="host",
                    details={"mount_point": "/run/media/daniele/09FA16D309FA16D3"},
                    message="unsafe device removal",
                    occurred_at=datetime.now(timezone.utc) - timedelta(minutes=5),
                )
                with patch(
                    "fedora_system_monitor.capsules.runtime.coordinator.run_command",
                    return_value=Namespace(ok=True,stdout=json.dumps({"filesystems":[{"target":"/run/media/daniele/09FA16D309FA16D3"}]})),
                ):
                    recoveries = _derived_recoveries(
                        database,
                        [],
                        scope="five_minute",
                        collector_healthy=True,
                    )
                self.assertEqual(len(recoveries), 1)
                self.assertEqual(recoveries[0].key, "event:unsafe_device_removal:host")
                self.assertFalse(recoveries[0].active)
                self.assertEqual(recoveries[0].details["recovery_source"], "mount_point_present")
            finally:
                database.close()

    def test_new_boot_recovers_oom_alert(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "monitor.sqlite3")
            try:
                database.open_alert_transition(
                    "event:oom_kill:host",
                    category="system",
                    name="oom_kill",
                    severity="critical",
                    source="kernel",
                    device_id="host",
                    details={"journal_identity": {"boot_id": "old-boot"}},
                    message="oom kill",
                )
                with patch.object(Path, "read_text", return_value="current-boot\n"):
                    recoveries = _derived_recoveries(database, [], collector_healthy=True)
                self.assertEqual(len(recoveries), 1)
                self.assertEqual(recoveries[0].details["recovery_source"], "new_boot")
            finally:
                database.close()

    def test_absent_smartd_device_recovers_no_such_device_alert(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "monitor.sqlite3")
            try:
                database.open_alert_transition(
                    "event:smartd:smart-alert:missing",
                    category="hardware",
                    name="smartd_smart_alert",
                    severity="warning",
                    source="smartd",
                    device_id="smartd:missing",
                    details={
                        "device_node": "/dev/fedora-system-monitor-missing-test",
                        "smartd_message": (
                            "Device: /dev/fedora-system-monitor-missing-test [USB NVMe ASMedia], "
                            "open() of NVMe device failed: No such device"
                        ),
                    },
                    message="SMART disk alert: open() of NVMe device failed: No such device",
                )
                with patch(
                    "fedora_system_monitor.capsules.runtime.coordinator.run_command",
                    return_value=Namespace(ok=True, stdout="/dev/nvme0 -d nvme # /dev/nvme0, NVMe device\n"),
                ):
                    recoveries = _derived_recoveries(database, [], collector_healthy=True)
                self.assertEqual(len(recoveries), 1)
                self.assertEqual(recoveries[0].details["recovery_source"], "smartd_device_absent")
            finally:
                database.close()

    def test_complete_filesystem_scan_recovers_absent_capacity_alert(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "monitor.sqlite3")
            try:
                database.open_alert_transition(
                    "filesystem.free_percent:old-filesystem",
                    category="filesystem",
                    name="filesystem.free_percent",
                    severity="critical",
                    source="statvfs",
                    device_id="old-filesystem",
                    message="filesystem free space is 3.0%",
                )
                metrics = [{"name": "filesystem.free_percent", "device_id": "current-filesystem"}]
                recoveries = _derived_recoveries(
                    database,
                    [],
                    metrics,
                    scope="five_minute",
                    collector_healthy=True,
                )
                self.assertEqual(len(recoveries), 1)
                self.assertEqual(recoveries[0].details["recovery_source"], "filesystem_not_mounted")
            finally:
                database.close()


if __name__ == "__main__":
    unittest.main()
