"""Daily maintenance path, including a real subprocess and disposable SQLite files."""
from __future__ import annotations

from contextlib import ExitStack, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from fedora_system_monitor.app import main
from fedora_system_monitor.capsules import database as storage
from fedora_system_monitor.capsules.command import CommandResult, run_command
from fedora_system_monitor.capsules.config import load_config
from fedora_system_monitor.capsules.notifications import NotificationResult
from fedora_system_monitor.capsules.runtime import coordinator as core


def fixture_worker(mode, arguments):
    """Replace hardware, alerts and remote calls. Delay inside SQLite's first VM step."""
    connect = sqlite3.connect
    result = core.CollectionResult("daily", errors=["inventory fixture"] if mode == "slow" else [])

    def traced(path, *args, **kwargs):
        connection = connect(path, *args, **kwargs)
        if Path(path).name == "candidate.sqlite3":
            def progress():
                connection.set_progress_handler(None, 0)
                print("inside_integrity", file=sys.stderr, flush=True)
                time.sleep(20 if mode == "interrupt" else 0.08)
                return 0

            def trace(statement):
                if statement == "PRAGMA integrity_check":
                    connection.set_progress_handler(progress, 1)

            connection.set_trace_callback(trace)
        return connection

    with (
        patch.object(core, "collect_scope", return_value=result),
        patch.object(core, "_flush_transition_notifications"),
        patch.object(storage, "_rotational_backup", return_value=True),
        patch.object(storage, "_backup_reclaim", return_value=None),
        patch.object(storage, "_backup_headroom", return_value=True),
        patch.object(sqlite3, "connect", side_effect=traced),
        ExitStack() as stack,
    ):
        if mode == "bad_live":
            stack.enter_context(patch.object(storage.Database, "integrity_check", return_value=["broken"]))
        return main(arguments)


class DailyBackupTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.db_path = self.root / "source.sqlite3"
        self.directory = self.root / "copies"
        self.directory.mkdir()
        self.prior = self.directory / "monitor-20260101T040500Z.sqlite3"
        self.cfg = self.root / "fixture.toml"
        self.cfg.write_text(f'[monitor]\nbackup_directory = "{self.directory}"\n'
                            f'lock_path = "{self.root / "collector.lock"}"\n')
        with storage.Database(self.db_path) as db:
            db.set_state("last-success:daily", 41)
            db.backup(self.prior)
        self.original = self.prior.read_bytes()

    def collect(self, mode):
        def run(command, *, timeout, max_output, env):
            self.assertEqual(timeout, 1200)
            self.assertIn("collect-worker", command)
            self.assertEqual(list((self.directory / env["_FSM_DAILY_STAGE"]).iterdir()), [])
            if mode == "incomplete":
                return CommandResult((), 0, json.dumps({"scope": "daily", "outcome": "partial",
                                     "duration_ms": 1, "maintenance": {"db_check": {"ok": True}}}), "", 1)
            script = ("import sys; from test_daily_backup import fixture_worker; "
                      "sys.exit(fixture_worker(sys.argv[1], sys.argv[2:]))")
            source = Path(core.__file__).resolve().parents[3]
            paths = [str(Path(__file__).resolve().parent), str(source)]
            worker = run_command(
                [sys.executable, "-B", "-c", script, mode, *command[3:]],
                env={**env, "PYTHONPATH": os.pathsep.join(paths)},
                timeout=2 if mode == "interrupt" else 10, max_output=max_output,
            )
            self.assertIn("inside_integrity", worker.stderr)
            self.assertEqual(worker.stderr.count("inside_integrity"), 1)
            self.assertEqual(worker.timed_out, mode == "interrupt")
            return worker

        output = StringIO()
        sent = NotificationResult("uptime-kuma", "fixture", False, False, "test")
        with (
            patch.object(core, "run_command", side_effect=run) as runner,
            patch.object(core, "send_category_heartbeat", return_value=sent) as heartbeat,
            redirect_stdout(output),
        ):
            rc = main(["--config", str(self.cfg), "--database", str(self.db_path), "collect", "daily", "--json"])
        runner.assert_called_once()
        payload = json.loads(output.getvalue())
        passed = mode == "slow"
        self.assertEqual(rc, 0 if passed else 1)
        self.assertIs(payload["passed"], passed)
        self.assertEqual([x.kwargs["healthy"] for x in heartbeat.call_args_list], [passed, passed])
        self.assertEqual(self.original, self.prior.read_bytes())
        self.assertEqual(list(self.directory.glob(".fsm-daily-*")), [])
        with storage.Database(self.db_path) as db:
            last = db.get_state("last-success:daily")
            self.assertEqual(last > 41, passed)
            if not passed:
                self.assertEqual(last, 41)
        return payload["results"][0]

    def test_slow_full_check_keeps_inventory_warnings_and_validates_both_databases(self):
        result = self.collect("slow")
        self.assertEqual(result["outcome"], "partial")
        self.assertEqual(result["errors"], ["inventory fixture"])
        data = result["maintenance"]
        phases = data["resource_phases"]
        self.assertEqual([item["phase"] for item in phases], [
            "summary", "backup_copy", "backup_prefetch", "backup_integrity", "retention",
            "summary_index", "live_integrity",
        ])
        self.assertGreaterEqual(phases[3]["wall_ms"], 75)
        self.assertTrue(phases[2]["prepared"])
        self.assertTrue(core._daily_verified(data))
        with storage.Database(self.directory / data["backup"], initialize=False) as copy:
            self.assertEqual(copy.integrity_check(), ["ok"])
            self.assertEqual(copy.get_state("last-success:daily"), 41)

    def test_timeout_during_full_check_is_error_and_publishes_nothing(self):
        result = self.collect("interrupt")
        self.assertEqual(result["outcome"], "error")
        self.assertEqual(result["subprocess"]["returncode"], 124)
        diagnostic = result["subprocess"]["stderr"]
        self.assertIn('"prepared":true', diagnostic)
        self.assertIn('{"event":"daily_begin","phase":"backup_integrity"}', diagnostic)
        self.assertNotIn('"phase":"retention"', diagnostic)
        self.assertEqual(list(self.directory.iterdir()), [self.prior])
        with storage.Database(self.db_path) as db:
            self.assertEqual(db.query("SELECT outcome FROM collector_runs WHERE name='daily'"),
                             [{"outcome": "error"}])
            self.assertFalse(db.query("SELECT 1 FROM periodic_metrics WHERE name='database_integrity_ok'"))

    def test_bad_live_integrity_persists_negative_metric_and_fails_service(self):
        result = self.collect("bad_live")
        self.assertEqual(result["outcome"], "error")
        self.assertFalse(result["maintenance"]["db_check"]["ok"])
        self.assertTrue(result["maintenance"]["backup_verified"])
        with storage.Database(self.db_path) as db:
            self.assertEqual(db.query("SELECT outcome FROM collector_runs WHERE name='daily'"),
                             [{"outcome": "error"}])
            metric, = db.query("SELECT value,details_json FROM periodic_metrics WHERE name='database_integrity_ok'")
            self.assertEqual(metric["value"], 0)
            self.assertFalse(json.loads(metric["details_json"])["quick"])

    def test_missing_full_receipt_never_counts_as_success(self):
        self.assertEqual(self.collect("incomplete")["outcome"], "error")

    def test_invalid_copy_prevents_publication_retention_and_pruning(self):
        config = load_config(self.cfg)
        with storage.Database(self.db_path) as db, db._transaction() as conn:
            conn.execute("CREATE TABLE invalid (number INTEGER CHECK (number > 0))")
            conn.execute("PRAGMA ignore_check_constraints=ON")
            conn.execute("INSERT INTO invalid VALUES(-1)")
        with (
            storage.Database(self.db_path) as db,
            patch.object(db, "apply_retention") as retention,
            patch.object(core, "_prune_backups") as prune,
            self.assertRaisesRegex(storage.StorageError, "backup integrity check failed"),
        ):
            core._maintenance_daily(config, db)
        retention.assert_not_called()
        prune.assert_not_called()
        self.assertEqual(self.prior.read_bytes(), self.original)
        self.assertEqual(list(self.directory.iterdir()), [self.prior])

    def test_nonempty_sidecar_is_never_discarded_to_publish_the_main_file(self):
        def fake(candidate, **kwargs):
            candidate.write_bytes(b"fixture")
            candidate.with_name(candidate.name + "-wal").write_bytes(b"pending")

        with (
            storage.Database(self.db_path) as db,
            patch.object(db, "backup", side_effect=fake),
            patch.object(db, "apply_retention") as retention,
            self.assertRaisesRegex(RuntimeError, "sidecars"),
        ):
            core._maintenance_daily(load_config(self.cfg), db)
        retention.assert_not_called()
        self.assertEqual(self.prior.read_bytes(), self.original)
        self.assertEqual(list(self.directory.iterdir()), [self.prior])

    def test_incomplete_or_inconsistent_receipt_is_not_verified(self):
        check = {"ok": True, "integrity": ["ok"], "foreign_key_errors": [], "indexes": {"ok": True}}
        data = {"backup": "snapshot", "backup_verified": True, "db_check": check, "retention": {}}
        self.assertTrue(core._daily_verified(data))
        for key in data:
            self.assertFalse(core._daily_verified({k: v for k, v in data.items() if k != key}))
        for key, bad in (("ok", False), ("indexes", {"ok": False}), ("integrity", ["broken"]),
                         ("foreign_key_errors", [1])):
            self.assertFalse(core._daily_verified({**data, "db_check": {**check, key: bad}}))

    def test_collision_never_replaces_an_existing_backup_or_prunes(self):
        config = load_config(self.cfg)
        with (
            storage.Database(self.db_path) as db,
            patch.object(core, "datetime", wraps=core.datetime) as clock,
            patch.object(db, "apply_retention") as retention,
            patch.object(core, "_prune_backups") as prune,
        ):
            clock.now.return_value = core.datetime.strptime("20260101T040500Z", "%Y%m%dT%H%M%SZ")
            with self.assertRaises(FileExistsError):
                core._maintenance_daily(config, db)
            retention.assert_not_called()
            prune.assert_not_called()
        self.assertEqual(self.prior.read_bytes(), self.original)
        self.assertEqual(list(self.directory.iterdir()), [self.prior])

    def test_reject_foreign_stage_and_nonempty_private_directory(self):
        occupied = self.directory / ".fsm-daily-occupied"
        occupied.mkdir(mode=0o700)
        (occupied / "candidate.sqlite3").write_bytes(b"untouched")
        (self.directory / ".fsm-daily-alias").symlink_to(self.directory)
        for name in (occupied.name, ".fsm-daily-alias", ".fsm-daily-x/../other", str(self.root)):
            with self.subTest(name=name), patch.dict(os.environ, {"_FSM_DAILY_STAGE": name}):
                with self.assertRaises(ValueError), core._daily_stage(self.directory):
                    self.fail("unsafe stage")
        self.assertEqual((occupied / "candidate.sqlite3").read_bytes(), b"untouched")


class PrefetchTest(unittest.TestCase):
    chunk = 256 * 1024**2

    def simulate(self, readings, reclaim=None):
        pages = MagicMock()
        pages.__enter__.return_value = pages
        pages.__len__.return_value = self.chunk + 4096
        info = {}
        with (
            ExitStack() as stack,
            patch.object(storage.mmap, "mmap", return_value=pages),
            patch.object(storage, "_backup_reclaim", side_effect=reclaim, return_value=None),
            patch.object(storage.time, "sleep") as pause,
            patch.object(Path, "read_text", side_effect=readings),
        ):
            prepared = storage._prefetch_backup(Path(__file__), stack, report=info, previous=(0, 0))
            self.assertIs(prepared, info["prepared"])
            self.assertEqual(info["waits"], pause.call_count)
            self.assertEqual(info["chunks"], pages.madvise.call_count)
        pages.__exit__.assert_called_once()
        return info, [c.args[1] for c in pages.madvise.call_args_list]

    def samples(self, *values):
        return [s for value in values for s in ("MemAvailable: 10000000 kB", f"full avg10={value} avg60=0.01")]

    def test_transient_pressure_recovers_without_repeating_first_chunk(self):
        info, offsets = self.simulate(self.samples(0, 2.4, 2, 1.8))
        self.assertTrue(info["prepared"])
        self.assertEqual(info["waits"], 2)
        self.assertEqual(offsets, [0, self.chunk])

    def test_evicted_prefix_gets_at_most_one_more_hint(self):
        sequence = [(0, 0), (self.chunk, 1), (self.chunk, 1), (2*self.chunk, 2), (2*self.chunk, 2)]
        info, offsets = self.simulate(self.samples(0, 0, 0, 0, 0), sequence)
        self.assertTrue(info["prepared"] and info["restarted"])
        self.assertEqual(info["waits"], 2)
        self.assertEqual(offsets, [0, 0, self.chunk])

    def test_transient_budget_is_shared_by_the_whole_file(self):
        info, offsets = self.simulate(self.samples(*([3] * 10 + [0] + [4] * 11)))
        self.assertFalse(info["prepared"])
        self.assertEqual((info["waits"], info["reason"]), (20, "pressure"))
        self.assertEqual(offsets, [0])

    def test_low_or_unknown_headroom_never_waits(self):
        for values in ([OSError()], ["MemAvailable: 4000 kB", "full avg10=2.2"], self.samples("nan")):
            info, offsets = self.simulate(values)
            self.assertEqual((info["waits"], offsets, info["prepared"]), (0, [], False))

    def test_reclaim_reader_returns_only_two_counters_or_none(self):
        with patch.object(Path, "read_text", side_effect=["pgscan_kswapd 42\npswpout 30\nother 42\n",
                                                         "pgscan_kswapd 42\n", OSError()]):
            self.assertEqual(storage._backup_reclaim(), (42 * os.sysconf("SC_PAGE_SIZE"), 30))
            self.assertIsNone(storage._backup_reclaim())
            self.assertIsNone(storage._backup_reclaim())
