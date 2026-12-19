from contextlib import closing
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import MagicMock, patch

from fedora_system_monitor.capsules import database as storage
from fedora_system_monitor.capsules.database import Database, SCHEMA_VERSION, StorageError
from fedora_system_monitor.capsules.reporting import build_daily_summary


class DatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "monitor.sqlite3"
        self.db = Database(self.database_path, hostname="test-host")

    def tearDown(self) -> None:
        self.db.close()
        self.temporary_directory.cleanup()

    def test_condition_batch_preserves_expiry_namespace_and_read_after_write(self):
        key = "alert-condition:job"
        self.db.set_state(key, {"stale": True}, expires_at=datetime.now(timezone.utc) - timedelta(seconds=5))
        self.db.set_state(key, "private", namespace="collector")
        with patch.object(self.db, "_new_connection", wraps=self.db._new_connection) as opened:
            with self.db.alert_condition_batch() as (read, write):
                self.assertEqual(read(key, {}), {})
                write(key, {"active_level": "warning"})
                self.assertEqual(read(key)["active_level"], "warning")
                write(key, {"recovery_samples": 1})
            self.assertEqual(opened.call_count, 1)
        self.assertEqual(self.db.get_state(key), {"recovery_samples": 1})
        self.assertEqual(self.db.get_state(key, namespace="collector"), "private")

    def test_condition_transaction_rolls_back_all_states_on_failure(self):
        self.db.set_state("alert-condition:a", 2)
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            with self.db.alert_condition_batch() as (_, write):
                write("alert-condition:a", 3)
                write("alert-condition:b", 1)
                raise RuntimeError("interrupted")
        self.assertEqual(self.db.get_state("alert-condition:a"), 2)
        self.assertIsNone(self.db.get_state("alert-condition:b"))

    def test_schema_wal_and_required_tables(self) -> None:
        self.assertEqual(self.db.schema_version, SCHEMA_VERSION)
        self.assertEqual(self.db.journal_mode, "wal")
        tables = {
            row["name"]
            for row in self.db.query("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        self.assertTrue(
            {
                "periodic_metrics",
                "events",
                "alerts",
                "hardware_inventory",
                "software_inventory",
                "collector_runs",
                "schema_versions",
                "config_versions",
                "dedup_state",
                "metric_aggregates",
                "summaries",
                "systemd_executions",
                "systemd_execution_entries",
                "systemd_journal_checkpoints",
            }.issubset(tables)
        )
        self.assertTrue(self.db.check_indexes()["ok"])

    def test_service_latest_index_and_v6_upgrade(self) -> None:
        query = (
            "SELECT device_id,MAX(id) AS id FROM periodic_metrics "
            "WHERE name='service.active' AND device_id IS NOT NULL "
            "GROUP BY device_id"
        )
        plan = " ".join(row["detail"] for row in self.db.query("EXPLAIN QUERY PLAN " + query))
        self.assertIn("idx_metrics_service_latest", plan)
        self.assertNotIn("USE TEMP B-TREE FOR GROUP BY", plan)

        self.db.insert_metrics(
            {"category": "service", "name": "service.active", "value": 1,
             "device_id": "user:test.service", "details": {"active_state": "active"}},
            cadence_seconds=60,
        )
        self.db.insert_metrics(
            {"category": "service", "name": "service.active", "value": 0,
             "device_id": "user:test.service", "details": {"active_state": "inactive"}},
            cadence_seconds=60,
        )
        previous = self.db.query(query)
        self.db.close()
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute("DROP INDEX idx_metrics_service_latest")
            connection.execute("DELETE FROM schema_versions WHERE version>=7")
        upgraded = Database(self.database_path)
        try:
            self.assertEqual(upgraded.initialize(), SCHEMA_VERSION)
            self.assertEqual(upgraded.query(query), previous)
            self.assertTrue(upgraded.check_indexes()["ok"])
            backups = list(self.database_path.parent.glob("monitor.sqlite3.pre-v7-*.bak"))
            self.assertEqual(len(backups), 1)
            with closing(sqlite3.connect(backups[0])) as backup:
                self.assertEqual(backup.execute("SELECT max(version) FROM schema_versions").fetchone()[0], 6)
                self.assertEqual(backup.execute("PRAGMA quick_check").fetchone()[0], "ok")
            upgraded.initialize()
            self.assertEqual(len(list(self.database_path.parent.glob("monitor.sqlite3.pre-v7-*.bak"))), 1)
        finally:
            upgraded.close()

    def test_schema_v1_is_migrated_in_place(self) -> None:
        legacy_path = Path(self.temporary_directory.name) / "legacy.sqlite3"
        legacy = Database(legacy_path)
        legacy.close()
        connection = sqlite3.connect(legacy_path)
        try:
            connection.execute("DROP VIEW IF EXISTS current_alerts")
            connection.execute("DROP VIEW IF EXISTS recent_events")
            for column in ("last_notification_error", "last_notification_status", "message"):
                connection.execute(f"ALTER TABLE alerts DROP COLUMN {column}")
            connection.execute("DELETE FROM schema_versions WHERE version >= 2")
            connection.commit()
        finally:
            connection.close()
        migrated = Database(legacy_path)
        try:
            self.assertEqual(migrated.schema_version, SCHEMA_VERSION)
            columns = {row["name"] for row in migrated.query("PRAGMA table_info(alerts)")}
            self.assertTrue(
                {"message", "last_notification_status", "last_notification_error"}.issubset(columns)
            )
        finally:
            migrated.close()

    def test_schema_v3_migration_is_idempotent(self) -> None:
        self.db.close()
        connection = sqlite3.connect(self.database_path)
        try:
            connection.execute("DROP VIEW IF EXISTS current_alerts")
            connection.execute("DROP VIEW IF EXISTS recent_events")
            connection.execute("DELETE FROM schema_versions WHERE version >= 4")
            connection.commit()
        finally:
            connection.close()

        migrated = Database(self.database_path)
        try:
            self.assertEqual(migrated.schema_version, SCHEMA_VERSION)
            self.assertEqual(migrated.initialize(), SCHEMA_VERSION)
            versions = migrated.query("SELECT version FROM schema_versions WHERE version = 4")
            self.assertEqual(versions, [{"version": 4}])
            views = {
                row["name"]
                for row in migrated.query("SELECT name FROM sqlite_master WHERE type = 'view'")
            }
            self.assertTrue({"current_alerts", "recent_events"}.issubset(views))
            self.assertEqual(migrated.integrity_check(), ["ok"])
            self.assertEqual(migrated.query("PRAGMA foreign_key_check"), [])
        finally:
            migrated.close()

    def test_datasette_alert_and_event_views_are_bounded_and_preserve_raw_fields(self) -> None:
        connection = sqlite3.connect(self.database_path)
        try:
            connection.executemany(
                """INSERT INTO events
                   (timestamp_utc, timestamp_local, hostname, category, name,
                    severity, source, details_json, outcome, dedup_key,
                    occurrence_count, first_seen_utc, last_seen_utc)
                   VALUES (?, ?, 'test-host', 'storage', ?, 'warning', 'test',
                           ?, 'ok', ?, 1, ?, ?)""",
                [
                    (
                        f"2026-01-01T00:{index // 60:02d}:{index % 60:02d}Z",
                        f"2026-01-01T01:{index // 60:02d}:{index % 60:02d}+01:00",
                        f"event-{index}",
                        json.dumps({"raw_index": index}),
                        f"event-key-{index}",
                        f"2026-01-01T00:{index // 60:02d}:{index % 60:02d}Z",
                        f"2026-01-01T00:{index // 60:02d}:{index % 60:02d}Z",
                    )
                    for index in range(501)
                ],
            )
            connection.executemany(
                """INSERT INTO alerts
                   (timestamp_utc, timestamp_local, hostname, category, name,
                    severity, source, details_json, outcome, alert_key, status,
                    first_seen_utc, last_seen_utc, message)
                   VALUES (?, ?, 'test-host', 'disk', ?, ?, 'test', ?, 'open',
                           ?, ?, ?, ?, ?)""",
                [
                    (
                        f"2026-01-01T00:{index // 60:02d}:{index % 60:02d}Z",
                        f"2026-01-01T01:{index // 60:02d}:{index % 60:02d}+01:00",
                        f"alert-{index}",
                        "critical" if index == 104 else "warning",
                        json.dumps({"raw_index": index}),
                        f"alert-key-{index}",
                        "recovered" if index == 105 else "active",
                        f"2026-01-01T00:{index // 60:02d}:{index % 60:02d}Z",
                        f"2026-01-01T00:{index // 60:02d}:{index % 60:02d}Z",
                        f"Readable alert {index}",
                    )
                    for index in range(106)
                ],
            )
            connection.commit()
        finally:
            connection.close()

        current_alerts = self.db.query(
            "SELECT * FROM current_alerts ORDER BY last_seen_utc DESC, id DESC"
        )
        recent_events = self.db.query(
            "SELECT * FROM recent_events ORDER BY timestamp_utc DESC, id DESC"
        )
        self.assertEqual(len(current_alerts), 100)
        self.assertEqual(len(recent_events), 500)
        self.assertEqual(current_alerts[0]["alert_key"], "alert-key-104")
        self.assertEqual(current_alerts[0]["details_json"], '{"raw_index": 104}')
        self.assertEqual(current_alerts[0]["timestamp_local"], "2026-01-01T01:01:44+01:00")
        self.assertEqual(current_alerts[0]["display_summary"], "Readable alert 104")
        self.assertEqual(recent_events[-1]["dedup_key"], "event-key-1")
        self.assertEqual(recent_events[-1]["details_json"], '{"raw_index": 1}')
        self.assertEqual(recent_events[-1]["timestamp_utc"], "2026-01-01T00:00:01Z")
        self.assertEqual(recent_events[-1]["timestamp_local"], "2026-01-01T01:00:01+01:00")
        self.assertEqual(recent_events[-1]["display_summary"], "storage: event-1")
        self.assertEqual(self.db.integrity_check(), ["ok"])
        self.assertEqual(self.db.query("PRAGMA foreign_key_check"), [])

    def test_metric_batch_is_transactional(self) -> None:
        with self.assertRaises(StorageError):
            self.db.insert_metrics(
                [
                    {"name": "cpu.used", "value": 20.0},
                    {"name": "invalid", "value": "not numeric"},
                ]
            )
        self.assertEqual(self.db.table_counts()["periodic_metrics"], 0)
        count = self.db.insert_metrics(
            [
                {"name": "cpu.used", "value": 20.0, "unit": "percent"},
                {"name": "memory.available", "value": 1024, "unit": "bytes"},
            ],
            cadence_seconds=60,
        )
        self.assertEqual(count, 2)
        row = self.db.query("SELECT timestamp_utc, timestamp_local, hostname FROM periodic_metrics LIMIT 1")[0]
        self.assertTrue(row["timestamp_utc"].endswith("Z"))
        self.assertIn("+", row["timestamp_local"])
        self.assertEqual(row["hostname"], "test-host")

    def test_event_deduplication_window(self) -> None:
        instant = datetime(2026, 7, 10, 8, 0, tzinfo=timezone.utc)
        event = {
            "category": "hardware",
            "name": "usb_connected",
            "device_id": "usb-serial-1",
            "source": "udev",
            "details": {"vendor": "Example"},
        }
        self.assertEqual(self.db.insert_events(event, occurred_at=instant), 1)
        self.assertEqual(
            self.db.insert_events(event, occurred_at=instant + timedelta(seconds=30)),
            0,
        )
        rows = self.db.query("SELECT occurrence_count, first_seen_utc, last_seen_utc FROM events")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["occurrence_count"], 2)
        self.assertNotEqual(rows[0]["first_seen_utc"], rows[0]["last_seen_utc"])
        self.assertEqual(
            self.db.insert_events(event, occurred_at=instant + timedelta(minutes=10)),
            1,
        )
        self.assertEqual(self.db.table_counts()["events"], 2)

    def test_consolidation_merges_exact_non_journal_duplicates(self) -> None:
        instant = datetime(2026, 7, 10, 8, 0, tzinfo=timezone.utc)
        event = {"category": "system", "name": "system_boot", "source": "systemd", "dedup_key": "boot:one", "details": {"boot_id": "one"}}
        self.db.insert_events(event, occurred_at=instant, dedup_window_seconds=0)
        self.db.insert_events(event, occurred_at=instant, dedup_window_seconds=0)
        self.assertEqual(self.db.table_counts()["events"], 2)
        result = self.db.consolidate_journal_events()
        self.assertEqual(result["duplicates_removed"], 1)
        rows = self.db.query("SELECT occurrence_count FROM events")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["occurrence_count"], 2)

    def test_json_state_and_secret_redaction(self) -> None:
        self.db.set_state("network", {"online": True, "token": "do-not-store"})
        self.assertEqual(
            self.db.get_state("network"),
            {"online": True, "token": "[REDACTED]"},
        )
        self.assertEqual(self.db.get_state("missing", {"fallback": True}), {"fallback": True})

    def test_alert_hysteresis_and_historical_recovery(self) -> None:
        arguments = {
            "threshold": 90.0,
            "hysteresis": 5.0,
            "category": "thermal",
            "name": "cpu_temperature",
            "unit": "celsius",
            "message": "CPU temperature is high",
        }
        self.assertEqual(self.db.evaluate_alert("cpu-hot", 91.0, **arguments), "opened")
        self.assertTrue(
            self.db.mark_alert_notification("cpu-hot", "failed", "token=do-not-store")
        )
        notification = self.db.query(
            "SELECT message, last_notification_status, last_notification_error FROM alerts"
        )[0]
        self.assertEqual(notification["message"], "CPU temperature is high")
        self.assertEqual(notification["last_notification_status"], "failed")
        self.assertNotIn("do-not-store", notification["last_notification_error"])
        self.assertEqual(self.db.evaluate_alert("cpu-hot", 88.0, **arguments), "updated")
        self.assertEqual(self.db.evaluate_alert("cpu-hot", 84.0, **arguments), "recovered")
        self.assertEqual(self.db.active_alerts(), [])
        recovered = self.db.query("SELECT status, recovered_at_utc FROM alerts")
        self.assertEqual(recovered[0]["status"], "recovered")
        self.assertIsNotNone(recovered[0]["recovered_at_utc"])
        self.assertEqual(self.db.evaluate_alert("cpu-hot", 96.0, **arguments), "opened")
        self.assertEqual(self.db.table_counts()["alerts"], 2)
        self.assertEqual(len(self.db.active_alerts()), 1)

    def test_collector_runs_and_inventory_snapshots(self) -> None:
        run_id = self.db.start_collector_run("minute", cadence_seconds=60)
        self.db.finish_collector_run(run_id, metrics_inserted=4)
        run = self.db.query("SELECT outcome, metrics_inserted, duration_ms FROM collector_runs")[0]
        self.assertEqual(run["outcome"], "ok")
        self.assertEqual(run["metrics_inserted"], 4)
        self.assertGreaterEqual(run["duration_ms"], 0)

        hardware_snapshot = self.db.insert_hardware_snapshot(
            {"name": "Example disk", "stable_id": "disk-1", "size_bytes": 1000}
        )
        software_snapshot = self.db.insert_software_snapshot(
            {"name": "example", "version": "1.0", "architecture": "x86_64"}
        )
        self.assertTrue(hardware_snapshot.startswith("hardware-"))
        self.assertTrue(software_snapshot.startswith("software-"))
        self.assertEqual(self.db.table_counts()["hardware_inventory"], 1)
        self.assertEqual(self.db.table_counts()["software_inventory"], 1)

    def test_inventory_retention_thins_old_snapshots(self) -> None:
        now = datetime(2026, 7, 10, 12, 0, tzinfo=timezone.utc)
        old_first = now - timedelta(days=70)
        old_second = old_first + timedelta(days=1)
        recent = now - timedelta(days=2)
        for prefix, insert in (
            ("hardware", self.db.insert_hardware_snapshot),
            ("software", self.db.insert_software_snapshot),
        ):
            insert(
                {"name": "item", "stable_id": "item"},
                snapshot_id=f"{prefix}-old-first",
                collected_at=old_first,
            )
            insert(
                {"name": "item", "stable_id": "item"},
                snapshot_id=f"{prefix}-old-second",
                collected_at=old_second,
            )
            insert(
                {"name": "item", "stable_id": "item"},
                snapshot_id=f"{prefix}-recent",
                collected_at=recent,
            )
        result = self.db.apply_retention(now=now, inventory_daily_days=35)
        self.assertEqual(result["hardware_inventory_deleted"], 1)
        self.assertEqual(result["software_inventory_deleted"], 1)
        hardware_ids = {
            row["snapshot_id"]
            for row in self.db.query("SELECT DISTINCT snapshot_id FROM hardware_inventory")
        }
        self.assertEqual(hardware_ids, {"hardware-old-second", "hardware-recent"})

    def test_retention_aggregates_before_deleting_metrics(self) -> None:
        now = datetime(2026, 7, 10, 12, 0, tzinfo=timezone.utc)
        old = now - timedelta(days=20)
        recent = now - timedelta(days=1)
        self.db.insert_metrics(
            [
                {"name": "cpu.used", "value": 10.0, "timestamp_utc": old, "severity": "info"},
                {
                    "name": "cpu.used",
                    "value": 30.0,
                    "timestamp_utc": old + timedelta(minutes=1),
                    "severity": "warning",
                },
                {"name": "cpu.used", "value": 15.0, "timestamp_utc": recent},
            ],
            cadence_seconds=60,
        )
        result = self.db.apply_retention(now=now, metric_days_by_cadence={60: 14})
        self.assertEqual(result["metrics_deleted"], 2)
        self.assertEqual(result["aggregates_written"], 1)
        remaining = self.db.query("SELECT value FROM periodic_metrics")
        self.assertEqual([row["value"] for row in remaining], [15.0])
        aggregate = self.db.query(
            "SELECT minimum, maximum, average, percentile_95, sample_count, problematic_seconds "
            "FROM metric_aggregates"
        )[0]
        self.assertEqual(aggregate["minimum"], 10.0)
        self.assertEqual(aggregate["maximum"], 30.0)
        self.assertEqual(aggregate["average"], 20.0)
        self.assertEqual(aggregate["percentile_95"], 30.0)
        self.assertEqual(aggregate["sample_count"], 2)
        self.assertEqual(aggregate["problematic_seconds"], 60)

    def test_retention_only_aggregates_complete_utc_buckets(self) -> None:
        now = datetime(2026, 7, 10, 12, 0, tzinfo=timezone.utc)
        complete_day = datetime(2026, 6, 25, tzinfo=timezone.utc)
        boundary_day = datetime(2026, 6, 26, tzinfo=timezone.utc)
        for instant, value in (
            (complete_day + timedelta(hours=1), 10),
            (complete_day + timedelta(hours=23), 20),
            (boundary_day + timedelta(hours=1), 30),
            (boundary_day + timedelta(hours=13), 40),
        ):
            self.db.insert_metrics(
                {"name": "bucket.metric", "value": value, "timestamp_utc": instant},
                cadence_seconds=60,
            )

        result = self.db.apply_retention(now=now, metric_days_by_cadence={60: 14})

        self.assertEqual(result["metrics_deleted"], 2)
        self.assertEqual(result["aggregates_written"], 1)
        remaining = self.db.query("SELECT value FROM periodic_metrics ORDER BY timestamp_utc")
        self.assertEqual([row["value"] for row in remaining], [30.0, 40.0])
        aggregate = self.db.query(
            "SELECT bucket_start_utc,bucket_end_utc,period_seconds,sample_count FROM metric_aggregates"
        )[0]
        self.assertEqual(aggregate["bucket_start_utc"], "2026-06-25T00:00:00Z")
        self.assertEqual(aggregate["bucket_end_utc"], "2026-06-26T00:00:00Z")
        self.assertEqual(aggregate["period_seconds"], 86400)
        self.assertEqual(aggregate["sample_count"], 2)

    def test_aggregate_handles_duplicates_null_boolean_and_counter_reset(self) -> None:
        now = datetime(2026, 7, 10, 12, 0, tzinfo=timezone.utc)
        day = datetime(2026, 6, 24, tzinfo=timezone.utc)
        self.db.insert_metrics(
            [
                {"name": "boolean.metric", "value": 0, "unit": "boolean", "timestamp_utc": day},
                {"name": "boolean.metric", "value": 1, "unit": "boolean", "timestamp_utc": day + timedelta(minutes=1)},
                {"name": "nullable.metric", "value": None, "timestamp_utc": day},
                {"name": "nullable.metric", "value": 4, "timestamp_utc": day + timedelta(minutes=1)},
                {"name": "duplicate.metric", "value": 10, "timestamp_utc": day},
                {"name": "duplicate.metric", "value": 20, "timestamp_utc": day},
                {"name": "duplicate.metric", "value": 30, "timestamp_utc": day + timedelta(minutes=1)},
                {"name": "interface_rx_bytes", "value": 100, "unit": "bytes", "device_id": "eth0", "timestamp_utc": day},
                {"name": "interface_rx_bytes", "value": 150, "unit": "bytes", "device_id": "eth0", "timestamp_utc": day + timedelta(minutes=1)},
                {"name": "interface_rx_bytes", "value": 20, "unit": "bytes", "device_id": "eth0", "timestamp_utc": day + timedelta(minutes=2)},
                {"name": "interface_rx_bytes", "value": 50, "unit": "bytes", "device_id": "eth0", "timestamp_utc": day + timedelta(minutes=3)},
            ],
            cadence_seconds=60,
        )

        self.db.apply_retention(now=now, metric_days_by_cadence={60: 14})
        rows = {row["name"]: row for row in self.db.query("SELECT * FROM metric_aggregates")}

        self.assertEqual(rows["boolean.metric"]["minimum"], 0)
        self.assertEqual(rows["boolean.metric"]["maximum"], 1)
        self.assertEqual(rows["boolean.metric"]["average"], 0.5)
        nullable_details = json.loads(rows["nullable.metric"]["details_json"])
        self.assertEqual(rows["nullable.metric"]["sample_count"], 2)
        self.assertEqual(nullable_details["numeric_sample_count"], 1)
        self.assertEqual(rows["duplicate.metric"]["sample_count"], 2)
        self.assertEqual(rows["duplicate.metric"]["average"], 25)
        duplicate_details = json.loads(rows["duplicate.metric"]["details_json"])
        self.assertEqual(duplicate_details["duplicate_samples_discarded"], 1)
        counter_details = json.loads(rows["interface_rx_bytes"]["details_json"])
        self.assertEqual(counter_details["metric_kind"], "cumulative_counter")
        self.assertEqual(counter_details["counter_resets"], 1)
        self.assertEqual(counter_details["positive_delta_total"], 80)

    def test_late_metric_merge_updates_canonical_average_and_is_idempotent(self) -> None:
        now = datetime(2026, 7, 10, 12, 0, tzinfo=timezone.utc)
        day = datetime(2026, 6, 24, tzinfo=timezone.utc)
        self.db.insert_metrics(
            [
                {"name": "late.metric", "value": 10, "timestamp_utc": day},
                {"name": "late.metric", "value": 30, "timestamp_utc": day + timedelta(minutes=1)},
            ],
            cadence_seconds=60,
        )
        self.db.apply_retention(now=now, metric_days_by_cadence={60: 14})
        self.db.insert_metrics(
            {"name": "late.metric", "value": 50, "timestamp_utc": day + timedelta(minutes=2)},
            cadence_seconds=60,
        )
        self.db.apply_retention(now=now, metric_days_by_cadence={60: 14})
        second = self.db.apply_retention(now=now, metric_days_by_cadence={60: 14})

        row = self.db.query(
            "SELECT value,average,sample_count,details_json FROM metric_aggregates WHERE name='late.metric'"
        )[0]
        self.assertEqual(row["average"], 30)
        self.assertEqual(row["value"], 30)
        self.assertEqual(row["sample_count"], 3)
        self.assertEqual(second["aggregates_written"], 0)

    def test_concurrent_alert_open_has_one_transition(self) -> None:
        def open_once(_: int) -> bool:
            database = Database(self.database_path, hostname="test-host")
            try:
                _, transitioned = database.open_alert_transition(
                    "concurrent-alert",
                    category="system",
                    name="concurrent",
                    severity="critical",
                )
                return transitioned
            finally:
                database.close()

        with ThreadPoolExecutor(max_workers=8) as executor:
            transitions = list(executor.map(open_once, range(24)))

        self.assertEqual(sum(transitions), 1)
        rows = self.db.query(
            "SELECT status,occurrence_count FROM alerts WHERE alert_key='concurrent-alert'"
        )
        self.assertEqual(rows, [{"status": "active", "occurrence_count": 24}])

    def test_compact_does_not_run_blocking_full_vacuum(self) -> None:
        old = datetime(2025, 1, 1, tzinfo=timezone.utc)
        self.db.insert_metrics(
            [
                {"name": "vacuum.metric", "value": index, "timestamp_utc": old + timedelta(seconds=index)}
                for index in range(4000)
            ],
            cadence_seconds=60,
        )
        self.db.apply_retention(
            now=datetime(2026, 7, 10, tzinfo=timezone.utc),
            metric_days_by_cadence={60: 14},
            compact=False,
        )
        before = self.db.query("PRAGMA page_count")[0]["page_count"]

        self.db.compact()

        after = self.db.query("PRAGMA page_count")[0]["page_count"]
        self.assertEqual(after, before)
        self.assertGreater(self.db.query("PRAGMA freelist_count")[0]["freelist_count"], 0)

    def test_retention_processes_backlog_in_one_day_batches(self) -> None:
        start = datetime(2026, 6, 20, tzinfo=timezone.utc)
        for day in range(3):
            for minute in range(2):
                self.db.insert_metrics(
                    {
                        "name": "batch.metric",
                        "value": day * 10 + minute,
                        "timestamp_utc": start
                        + timedelta(days=day, minutes=minute),
                    },
                    cadence_seconds=60,
                )
        batch_sizes: list[int] = []
        original = self.db._aggregate_metrics

        def record_batch(connection: sqlite3.Connection, rows: sqlite3.Cursor) -> int:
            self.assertIsInstance(rows, sqlite3.Cursor)
            batch = list(rows)
            batch_sizes.append(len(batch))
            return original(connection, batch)

        with patch.object(self.db, "_aggregate_metrics", side_effect=record_batch):
            self.db.apply_retention(
                now=datetime(2026, 7, 10, tzinfo=timezone.utc),
                metric_days_by_cadence={60: 14},
            )

        self.assertEqual(batch_sizes, [2, 2, 2])

    def test_schema_v4_adds_cleanup_indexes_idempotently(self) -> None:
        self.db.close()
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute("DROP INDEX idx_metrics_collector_run")
            connection.execute("DROP INDEX idx_events_collector_run")
            connection.execute("DELETE FROM schema_versions WHERE version>=5")
        self.db = Database(self.database_path)
        self.assertEqual(self.db.schema_version, SCHEMA_VERSION)
        self.assertTrue(self.db.check_indexes()["ok"])
        self.db.initialize()
        self.assertEqual(self.db.query("SELECT count(*) n FROM schema_versions WHERE version=5"), [{"n": 1}])

    def test_collector_cleanup_uses_child_indexes_and_preserves_history(self) -> None:
        run = self.db.start_collector_run("minute", cadence_seconds=60)
        self.db.insert_metrics({"name": "kept.metric", "value": 1}, cadence_seconds=60, collector_run_id=run)
        self.db.insert_events({"name": "kept.event", "severity": "warning"}, collector_run_id=run)
        with self.db._connection() as connection:
            plan = connection.execute("EXPLAIN QUERY PLAN DELETE FROM collector_runs WHERE id=?", (run,)).fetchall()
        details = " ".join(row[3] for row in plan)
        self.assertIn("idx_metrics_collector_run", details)
        self.assertIn("idx_events_collector_run", details)
        self.assertNotIn("SCAN periodic_metrics", details)
        self.assertNotIn("SCAN events", details)
        with self.db._transaction() as connection:
            connection.execute("DELETE FROM collector_runs WHERE id=?", (run,))
        self.assertEqual(self.db.query("SELECT collector_run_id FROM periodic_metrics"), [{"collector_run_id": None}])
        self.assertEqual(self.db.query("SELECT collector_run_id FROM events"), [{"collector_run_id": None}])

    def test_utc_bucket_is_stable_across_copenhagen_dst_change(self) -> None:
        day = datetime(2026, 3, 29, tzinfo=timezone.utc)
        self.db.insert_metrics(
            [
                {"name": "dst.metric", "value": 1, "timestamp_utc": day + timedelta(minutes=30)},
                {"name": "dst.metric", "value": 2, "timestamp_utc": day + timedelta(hours=22, minutes=30)},
            ],
            cadence_seconds=3600,
        )

        self.db.apply_retention(
            now=datetime(2026, 4, 20, tzinfo=timezone.utc),
            metric_days_by_cadence={3600: 14},
        )

        row = self.db.query(
            "SELECT timestamp_local,bucket_start_utc,bucket_end_utc,period_seconds,details_json "
            "FROM metric_aggregates WHERE name='dst.metric'"
        )[0]
        self.assertEqual(row["bucket_start_utc"], "2026-03-29T00:00:00Z")
        self.assertEqual(row["bucket_end_utc"], "2026-03-30T00:00:00Z")
        self.assertEqual(row["period_seconds"], 86400)
        self.assertEqual(row["timestamp_local"], "2026-03-29T01:00:00+01:00")
        self.assertEqual(json.loads(row["details_json"])["missing_sample_count"], 22)

    def test_event_alert_and_inventory_retention_contract(self) -> None:
        now = datetime(2026, 7, 10, 12, 0, tzinfo=timezone.utc)
        very_old = now - timedelta(days=900)
        hardware_old = now - timedelta(days=366)
        hardware_kept = now - timedelta(days=364)
        self.db.insert_events(
            [
                {"category": "hardware", "name": "old_hardware", "timestamp_utc": hardware_old},
                {"category": "hardware", "name": "kept_hardware", "timestamp_utc": hardware_kept},
                {"category": "software", "name": "permanent_software", "timestamp_utc": very_old},
                {"category": "system", "name": "important_warning", "severity": "warning", "timestamp_utc": very_old},
                {"category": "system", "name": "old_info", "timestamp_utc": hardware_old},
            ],
            dedup_window_seconds=0,
        )
        self.db.open_alert(
            "old-recovered",
            category="system",
            name="old",
            occurred_at=very_old,
        )
        self.db.recover_alert("old-recovered", recovered_at=now - timedelta(days=731))
        self.db.open_alert(
            "active-old",
            category="system",
            name="active",
            occurred_at=very_old,
        )

        result = self.db.apply_retention(
            now=now,
            event_days=365,
            hardware_event_days=365,
            alert_days=730,
            software_events_permanent=True,
        )

        names = {row["name"] for row in self.db.query("SELECT name FROM events")}
        self.assertEqual(
            names,
            {"kept_hardware", "permanent_software", "important_warning"},
        )
        alerts = self.db.query("SELECT alert_key,status FROM alerts ORDER BY alert_key")
        self.assertEqual(alerts, [{"alert_key": "active-old", "status": "active"}])
        self.assertEqual(result["events_deleted"], 2)
        self.assertEqual(result["alerts_deleted"], 1)

    def test_daily_summary_preserves_latest_insert_per_name_and_nullable_device(self) -> None:
        names = ("memory.used_percent", "swap.used_percent", "temperature.cpu_c",
                 "temperature.nvme_c", "network.internet_reachable", "wifi.connected",
                 "filesystem.free_percent", "service.active", "software.updates_available")
        self.db.insert_metrics([
            {"name": name, "device_id": device, "category": "original", "value": 1}
            for name in (*names, "unrequested.metric") for device in (None, "a", "b")
        ], collected_at="2026-11-25T12:00:00Z")
        self.db.insert_metrics([
            {"name": name, "device_id": "a", "category": "late", "value": 2} for name in names
        ], collected_at="2026-11-24T12:00:00Z")
        reference = self.db.query("""
            SELECT m.* FROM periodic_metrics m JOIN (
                SELECT MAX(id) AS latest_id FROM periodic_metrics GROUP BY name,device_id
            ) latest ON latest.latest_id=m.id ORDER BY m.category,m.name,m.device_id
        """)
        expected = [row for row in reference if row["name"] in names]
        self.assertTrue(any(r["device_id"] is None and r["name"] == "service.active" for r in expected))
        before = build_daily_summary(self.database_path)
        self.assertEqual(before["current"], expected)
        self.db.ensure_daily_summary_index()
        self.db.ensure_daily_summary_index()
        self.assertEqual(build_daily_summary(self.database_path), before)
        with self.db._transaction() as connection:
            connection.execute("DROP INDEX idx_metrics_service_latest")
        self.assertEqual(build_daily_summary(self.database_path), before)

    def test_private_tmp_views_share_one_current_reading_per_filesystem_and_mount(self) -> None:
        from fedora_system_monitor.capsules.collectors import periodic
        from fedora_system_monitor.capsules.collectors.common import stable_hash
        from fedora_system_monitor.capsules.reporting import metrics_report
        from unittest.mock import patch

        parent = "/root/var/tmp"
        def root(instance):
            return f"{parent}/systemd-private-{'a' * 32}-fedora-system-monitor-collect@fast.service-{instance}/tmp"

        def add_view(filesystem, mount, view_root, legacy):
            with patch.object(periodic, "_filesystem_source_id", return_value=filesystem):
                current, _ = periodic._filesystem_device_id({"root": view_root}, mount)
            device = filesystem + ":" + stable_hash(f"{view_root}|{mount}", "view") if legacy else current
            self.db.insert_metrics({"name": "filesystem.free_percent", "source": "statvfs",
                "device_id": device, "details": {"mount_point": mount, "filesystem_root": view_root,
                                                "filesystem_id": filesystem}})
            return current

        first = add_view("fsuuid:a", "/var/tmp", root("ABC123"), True)
        second = add_view("fsuuid:a", "/var/tmp", root("DEF456"), True)
        self.assertEqual(first, second)
        expected = self.db.query("SELECT MAX(id) AS id FROM periodic_metrics")[0]["id"]
        legacy_rows = build_daily_summary(self.database_path)["current"]
        self.assertEqual([r["id"] for r in legacy_rows], [expected])
        self.assertEqual(add_view("fsuuid:a", "/var/tmp", parent, False), first)
        distinct = {first, add_view("fsuuid:b", "/var/tmp", root("GHI789"), False),
                    add_view("fsuuid:a", "/tmp", root("GHI789"), False),
                    add_view("fsuuid:a", "/var/tmp", "/another/subvolume", False),
                    add_view("fsuuid:a", "/var/tmp", root("GHI789").replace("fast.service", "fast.other"), False)}
        rows = build_daily_summary(self.database_path)["current"]
        self.assertEqual({r["device_id"] for r in rows}, distinct)
        self.assertEqual(len(rows), 5)
        self.assertEqual({r["id"] for r in metrics_report(self.database_path)}, {r["id"] for r in rows})
        self.assertEqual(self.db.query("SELECT COUNT(*) AS n FROM periodic_metrics")[0]["n"], 7)

    def test_backup_prefetch_requires_rotational_media_and_headroom(self):
        source, target = MagicMock(), MagicMock()
        source.stat.return_value.st_dev = 1
        target.stat.return_value.st_dev = 2
        target.stat.return_value.st_size = 6 * 1024**3
        with patch.object(Path, "read_text", return_value="1\n"):
            self.assertTrue(storage._rotational_backup(source, target))
            self.assertFalse(storage._rotational_backup(target, target))
            target.stat.return_value.st_size = 1024
            self.assertFalse(storage._rotational_backup(source, target))
        target.stat.return_value.st_size = 6 * 1024**3
        with patch.object(Path, "read_text", return_value="0\n"):
            self.assertFalse(storage._rotational_backup(source, target))
        with patch.object(Path, "read_text", side_effect=OSError):
            self.assertFalse(storage._rotational_backup(source, target))
            self.assertFalse(storage._backup_headroom(1))
        for gib, psi, ok in ((12, 0.1, True), (8, 0.0, False), (16, 2.3, False)):
            with patch.object(Path, "read_text", side_effect=[
                f"MemAvailable: {gib * 1024**2} kB\n", f"full avg10={psi} avg60=0.01\n"
            ]):
                self.assertEqual(storage._backup_headroom(6 * 1024**3), ok)

    def test_backup_prefetch_and_its_fallback_always_check_the_same_copy(self):
        from contextlib import contextmanager

        @contextmanager
        def observe(name):
            phases.append(name)
            yield

        connect = sqlite3.connect
        for outcome in ("prepared", "pressure", "unsupported"):
            with self.subTest(outcome=outcome):
                phases, statements = [], []
                copy = self.database_path.with_name(outcome + ".sqlite3")

                def traced(path, **kwargs):
                    conn = connect(path, **kwargs)
                    if path == str(copy):
                        conn.set_trace_callback(statements.append)
                    return conn

                pages = MagicMock()
                pages.__enter__.return_value = pages
                pages.__len__.return_value = 256 * 1024**2 + 4096
                if outcome == "unsupported":
                    pages.madvise.side_effect = OSError("unsupported hint")
                with patch.object(storage, "_rotational_backup", return_value=True), \
                        patch.object(storage, "_backup_reclaim", return_value=None), \
                        patch.object(storage, "_backup_headroom", side_effect=[True, outcome != "pressure"]), \
                        patch.object(storage.mmap, "mmap", return_value=pages), \
                        patch.object(storage.sqlite3, "connect", side_effect=traced):
                    self.db.backup(copy, observe_phase=observe)
                self.assertEqual(phases, ["backup_copy", "backup_prefetch", "backup_integrity"])
                self.assertEqual(pages.madvise.call_count, 2 if outcome == "prepared" else 1)
                pages.__exit__.assert_called_once()
                self.assertEqual("PRAGMA cache_size = -32768" in statements, outcome == "prepared")
                self.assertEqual(statements.count("PRAGMA integrity_check"), 1)
                self.assertNotIn("PRAGMA quick_check", statements)

    def test_missing_prefetch_does_not_hide_failed_backup_integrity(self):
        from contextlib import nullcontext

        with closing(sqlite3.connect(self.database_path)) as source:
            source.execute("CREATE TABLE invalid_test (n INTEGER CHECK (n > 0))")
            source.execute("PRAGMA ignore_check_constraints=ON")
            source.execute("INSERT INTO invalid_test VALUES (-1)")
            source.commit()
        copy = self.database_path.with_name("invalid.sqlite3")
        with patch.object(storage, "_rotational_backup", return_value=True), \
                patch.object(storage, "_backup_headroom", return_value=False), \
                self.assertRaisesRegex(StorageError, "backup integrity check failed"):
            self.db.backup(copy, observe_phase=lambda _: nullcontext())

    def test_summary_backup_integrity_and_index_checks(self) -> None:
        start = datetime(2026, 7, 9, tzinfo=timezone.utc)
        self.db.insert_summary(
            "daily",
            {"health": "ok", "alerts": 0},
            period_start=start,
            period_end=start + timedelta(days=1),
            health="ok",
        )
        self.assertEqual(self.db.latest_summary()["summary"]["alerts"], 0)
        backup_path = Path(self.temporary_directory.name) / "backups" / "monitor.sqlite3"
        from contextlib import contextmanager

        phases = []

        @contextmanager
        def observe(name):
            phases.append(name)
            yield

        self.assertEqual(self.db.backup(backup_path, observe_phase=observe), backup_path)
        self.assertEqual(phases, ["backup_copy", "backup_integrity"])
        backup = Database(backup_path, initialize=False)
        try:
            self.assertEqual(backup.integrity_check(), ["ok"])
            self.assertEqual(backup.table_counts()["summaries"], 1)
        finally:
            backup.close()
        check = self.db.db_check()
        self.assertTrue(check["ok"])
        self.assertEqual(check["integrity"], ["ok"])
        self.assertTrue(check["indexes"]["ok"])

    def test_query_cannot_mutate_through_pragma_or_with(self) -> None:
        self.db.insert_metrics({"name": "guard", "value": 1}, cadence_seconds=60)
        with self.assertRaises(sqlite3.OperationalError):
            self.db.query("PRAGMA user_version=7")
        with self.assertRaises(sqlite3.OperationalError):
            self.db.query("WITH target AS (SELECT id FROM periodic_metrics) DELETE FROM periodic_metrics RETURNING id")
        self.assertEqual(self.db.query("PRAGMA user_version")[0]["user_version"], 0)
        self.assertEqual(len(self.db.query("SELECT id FROM periodic_metrics")), 1)

    def test_event_control_fields_are_not_duplicated_into_details(self) -> None:
        self.db.insert_events(
            {"name": "event", "dedup_key": "event:key", "dedup_window_seconds": 10},
            dedup_window_seconds=10,
        )
        row = self.db.query("SELECT details_json FROM events")[0]
        self.assertNotIn("dedup_window_seconds", row["details_json"])

    def test_journal_cursor_identity_consolidates_legacy_duplicates(self) -> None:
        cursor = "s=journal;i=123;b=boot;m=456;t=789;x=hash"
        event = {
            "name": "disk_io_error",
            "details": {"journal_identity": {"cursor": cursor}},
            "dedup_key": "kernel:io:disk",
        }
        first = datetime(2026, 7, 10, 8, 0, tzinfo=timezone.utc)
        self.db.insert_events(event, occurred_at=first, dedup_window_seconds=300)
        self.db.insert_events(
            event,
            occurred_at=first - timedelta(hours=1),
            dedup_window_seconds=300,
        )
        self.assertEqual(self.db.table_counts()["events"], 2)

        result = self.db.consolidate_journal_events()

        self.assertEqual(result["duplicates_removed"], 1)
        self.assertEqual(result["cursors_seeded"], 1)
        self.assertTrue(self.db.journal_cursor_seen(cursor))
        rows = self.db.query("SELECT occurrence_count FROM events")
        self.assertEqual(rows, [{"occurrence_count": 2}])
        again = self.db.consolidate_journal_events()
        self.assertEqual(again, {"duplicates_removed": 0, "cursors_seeded": 0})


if __name__ == "__main__":
    unittest.main()
