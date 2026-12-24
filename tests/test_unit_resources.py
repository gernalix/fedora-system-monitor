import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from types import SimpleNamespace

from fedora_system_monitor.capsules.collectors import _COLLECTORS, unit_resources as scanner


class UnitResources(unittest.TestCase):
    unit = "user:1000:web.service"

    def scan(self, previous, minute, cpu, *, boot="test", inode=1, journal=None):
        samples = {self.unit: {"inode": inode, "cpu": cpu * 1_000_000, "memory": 100, "io": {}}}
        return scanner.assess({}, previous, samples, journal, boot=boot, now=minute*60,
                              wall=minute*60+1000, skipped=0)

    def test_fast_collector_opens_and_recovers_after_two_complete_low_windows(self):
        self.assertIn(("unit_resources", scanner.collect_unit_resources), _COLLECTORS["minute"])
        state = {}
        results = []
        for index, seconds in enumerate((0, 62, 124, 186, 187, 188)):
            result, state = self.scan(state, index, seconds)
            rows = [m for m in result.metrics if m["name"] == "service.resource.cpu_percent"]
            results.append([m["details"]["active"] for m in rows])
        self.assertEqual(results, [[], [], [], [True], [True], [False]])

    def test_reconciles_a_durable_close_before_assessing_the_next_completion(self):
        metric = "completed_cpu_seconds"
        state = {}
        for minute, value in enumerate((None, 350, 350)):
            journal = {self.unit: {metric: value}} if value is not None else {}
            _, state = self.scan(state, minute, 0, journal=journal)
        self.assertTrue(state["findings"][self.unit][metric]["open"])

        db = Mock()
        db.query.side_effect = [[], [{"recovered_epoch": 1140}]]
        scanner.reconcile_findings(state, db)
        result, state = self.scan(state, 3, 0, journal={self.unit: {metric: 53.13}})
        self.assertFalse(any(row["name"] == "service.resource." + metric for row in result.metrics))
        _, state = self.scan(state, 4, 0, journal={self.unit: {metric: 350}})
        result, _ = self.scan(state, 5, 0, journal={self.unit: {metric: 350}})
        self.assertTrue(any(row["name"] == "service.resource." + metric
                            and row["details"]["active"] for row in result.metrics))

    def test_prior_recovery_does_not_discard_newer_open_evidence(self):
        metric = "completed_cpu_seconds"
        state = {"wall": 1200, "findings": {self.unit: {metric: {"open": True, "seen": 1200}}}}
        db = Mock()
        db.query.side_effect = [[], [{"recovered_epoch": 1190}]]
        scanner.reconcile_findings(state, db)
        self.assertTrue(state["findings"][self.unit][metric]["open"])

    def test_restart_gap_and_missing_journal(self):
        _, state = self.scan({}, 0, 0)
        _, state = self.scan(state, 1, 65)
        result, state = self.scan(state, 2, 150, inode=2, journal={self.unit: {"restarts": 6}})
        self.assertTrue(state["findings"][self.unit]["restarts_min"]["open"])
        self.assertFalse("cpu_percent" in state["findings"][self.unit])
        for minute in (3, 4, 15):
            _, state = self.scan(state, minute, 0, boot="new")
        self.assertTrue(state["findings"][self.unit]["restarts_min"]["open"])

    def test_regression_below_absolute_cpu_limit(self):
        state = {}
        cpu = 0
        for minute in range(21):
            cpu += 1 if minute < 18 else 18
            result, state = self.scan(state, minute, cpu)
        row = next(m for m in result.metrics if m["name"] == "service.resource.cpu_percent")
        self.assertEqual(row["value"], 30)
        self.assertEqual(row["details"]["limit"], 20)

    def test_memory_ignores_only_clean_inactive_file_cache(self):
        mib = 1048576
        stats = {"inactive_file": 2048 * mib, "file_dirty": 128 * mib, "file_writeback": 64 * mib,
                 "file_mapped": 64 * mib, "shmem": 64 * mib}
        self.assertEqual(scanner.clean_inactive_file(2300 * mib, stats), 1728 * mib)
        self.assertIsNone(scanner.clean_inactive_file(1500 * mib, stats))
        self.assertIsNone(scanner.clean_inactive_file(2300 * mib, {"inactive_file": 2048 * mib}))
        state = {"boot": "test", "mono": 0, "samples": {
            self.unit: {"inode": 1, "baseline": {"memory_mib": (30, 200)}}},
            "findings": {self.unit: {"memory_mib": {"open": True}}}}
        outcomes = []
        for minute, counted in enumerate((572, 572, 2350, 2350, 2350), start=1):
            sample = {"inode": 1, "memory": (counted + 1728) * mib,
                      scanner.MEMORY_ADJUSTED: 1728 * mib}
            metrics, state = scanner.assess({}, state, {self.unit: sample}, None, boot="test",
                                            now=minute * 60, wall=minute * 60 + 1000, skipped=0)
            outcomes.append([(row["value"], row["details"]["active"], row["details"]["memory_total_mib"])
                             for row in metrics.metrics if row["name"] == "service.resource.memory_mib"])
            if minute == 1:
                self.assertEqual(state["samples"][self.unit]["baseline"]["memory_mib"], (1, 572))
        self.assertEqual(outcomes, [[(572, True, 2300)], [(572, False, 2300)], [], [], [(2350, True, 4078)]])

    def test_live_cgroup_memory_includes_raw_charge_and_adjustment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cgroup"
            devices = Path(tmp) / "devices"
            devices.mkdir()
            cgroup = root / "test.service"
            cgroup.mkdir(parents=True)
            (cgroup / "memory.current").write_text("2500000\n")
            (cgroup / "memory.stat").write_text(
                "inactive_file 1400000\nfile_dirty 200000\nfile_mapped 300000\nfile_writeback 0\nshmem 0\n")
            samples, skipped = scanner.read_cgroups(root, devices)
            self.assertEqual(skipped, 0)
            sample = samples["system:test.service"]
            self.assertEqual(sample["memory"], 2500000)
            self.assertEqual(sample[scanner.MEMORY_ADJUSTED], 900000)
            (cgroup / "memory.stat").unlink()
            samples, skipped = scanner.read_cgroups(root, devices)
            self.assertEqual(skipped, 0)
            self.assertEqual(scanner.rates(samples["system:test.service"], {}, 0)["memory_mib"], 2500000 / 1048576)

    def test_short_lived_jobs_between_samples(self):
        state = {}
        for minute in range(6):
            journal = {self.unit: {"completed_cpu_seconds": 350}} if minute in (2, 5) else {}
            result, state = scanner.assess({}, state, {}, journal, boot="b", now=minute*60,
                                           wall=minute*60+1000, skipped=0)
        self.assertTrue(any(m["name"] == "service.resource.completed_cpu_seconds" for m in result.metrics))

    def test_ended_unit_recovers_live_gauges_after_two_proven_idle_windows(self):
        other = "system:another.service"
        state = {"boot": "test", "mono": 0, "samples": {self.unit: {"inode": 1}, other: {"inode": 2}},
                 "findings": {self.unit: {name: {"open": True} for name in (
                     "io_ops_min", "memory_mib", "completed_cpu_seconds", "failed_runs")}}}
        for minute, (journal, skipped) in enumerate((({}, 0), ({}, 0), (None, 0), ({}, 1), ({}, 0), ({}, 0)), 1):
            metrics, state = scanner.assess({}, state, {other: {"inode": 2}}, journal,
                                            boot="test", now=minute * 60, wall=minute * 60 + 1000,
                                            skipped=skipped)
            recovered = {row["name"] for row in metrics.metrics if row["device_id"] == self.unit
                         and row["details"]["active"] is False}
            if minute < 6:
                self.assertFalse(recovered)
            else:
                self.assertEqual(recovered, {"service.resource.io_ops_min", "service.resource.memory_mib"})
        self.assertEqual(set(state["findings"][self.unit]), {"completed_cpu_seconds", "failed_runs"})

    def test_running_failure_recovery_requires_continuous_invocation_and_journal(self):
        state = {"findings": {self.unit: {"failed_runs": {"open": True}}}}
        evidence = []
        # Replacement, journal gap, and failure each interrupt a recovery.
        observations = [("a", {}), ("b", {}), ("b", {}), ("b", None),
                        ("b", {"failed_runs": 1}), ("c", {}), ("c", {}), ("c", {})]
        for minute, (invocation, activity) in enumerate(observations):
            snapshot = {"inode": 1}
            if activity == {}:
                snapshot["running_invocation"] = invocation * 32
            journal = None if activity is None else {self.unit: activity}
            result, state = scanner.assess({}, state, {self.unit: snapshot}, journal,
                                          boot="test", now=minute*60, wall=1000+minute*60, skipped=0)
            evidence.append([m["details"]["active"] for m in result.metrics
                             if m["name"] == "service.resource.failed_runs"])
        self.assertEqual(evidence, [[], [], [True], [], [True], [], [True], [False]])

    def test_probe_queries_only_open_quiet_services_in_their_manager(self):
        names = ["web.service", "job.service", "dead.service", "invalid.service", "busy.service", "ok.service"]
        samples = {"user:1000:" + name: {} for name in names}
        findings = {unit: {"failed_runs": {"open": not unit.endswith(":ok.service")}} for unit in samples}
        journal = {"user:1000:busy.service": {"restarts": 1}}
        running = ("Id=web.service\nActiveState=active\nSubState=running\nType=notify\n"
                   "MainPID=42\nResult=success\nInvocationID=" + "a"*32)
        response = "\n\n".join([running, running.replace("web.service", "job.service").replace("notify", "oneshot"),
                                running.replace("web.service", "dead.service").replace("MainPID=42", "MainPID=0"),
                                running.replace("web.service", "invalid.service").replace("a"*32, "bad")])
        with patch.object(scanner, "operator_identity", return_value=("operator", Path("/home/operator"), 1000)), \
             patch.object(scanner, "operator_external",
                          return_value=SimpleNamespace(ok=True, stdout=response)) as query, \
             patch.object(scanner, "external") as machine:
            scanner.observe_running_services({}, findings, samples, journal)
            machine.assert_not_called()
        command = query.call_args.args[1]
        self.assertEqual(command[:3], ["systemctl", "--user", "show"])
        self.assertEqual(command[command.index("--")+1:], names[:4])
        self.assertEqual([unit for unit, s in samples.items() if s.get("running_invocation")], [self.unit])
        with patch.object(scanner, "external") as machine, patch.object(scanner, "operator_external") as query:
            scanner.observe_running_services({}, {}, samples, {})
            machine.assert_not_called()
            query.assert_not_called()

    def test_probe_preserves_other_user_and_system_routing(self):
        names = ("system:web.service", "user:1001:web.service")
        samples = {unit: {} for unit in names}
        findings = {unit: {"failed_runs": {"open": True}} for unit in names}
        response = SimpleNamespace(ok=False)
        with patch.object(scanner, "operator_identity", return_value=("operator", Path("/home/operator"), 1000)), \
             patch.object(scanner, "external", return_value=response) as query:
            scanner.observe_running_services({}, findings, samples, {})
        commands = [call.args[1] for call in query.call_args_list]
        self.assertEqual(commands[0][:2], ["systemctl", "show"])
        self.assertEqual(commands[1][:4], ["systemctl", "--user", "--machine=1001@.host", "show"])
        self.assertTrue(all(not sample for sample in samples.values()))

    def test_repeating_failed_jobs_recover_only_after_observed_starts(self):
        state = {}
        active = []
        for minute, journal in enumerate(({}, {"failed_runs": 2}, {"failed_runs": 2}, {"failed_runs": 1},
                                          {}, {"starts": 1}, {"starts": 1})):
            result, state = scanner.assess({}, state, {}, {self.unit: journal} if journal else {},
                                           boot="b", now=minute*60, wall=minute*60+1000, skipped=0)
            active.append([m["details"]["active"] for m in result.metrics
                           if m["name"] == "service.resource.failed_runs"])
        self.assertEqual(active, [[], [], [], [True], [], [True], [False]])

    def test_short_job_memory_peak_excludes_unavailable_counters_and_keeps_highest_run(self):
        base = {"_PID": "1", "MESSAGE_ID": scanner.USAGE, "UNIT": "batch.service"}
        events = [{**base, "MEMORY_PEAK": value} for value in
                  (str(2200 * 1048576), str(2500 * 1048576), str(2**64 - 1), "[not set]")]
        reply = SimpleNamespace(ok=True, stdout="\n".join(map(json.dumps, events)))
        with patch.object(scanner, "external", return_value=reply):
            unit = "system:batch.service"
            usage = scanner.journal_window({}, 1000, 1060)
            self.assertEqual(usage[unit], {"completed_memory_peak_mib": 2500})
        state = {}
        observed = []
        low = {unit: {"completed_memory_peak_mib": 800}}
        for minute, journal in enumerate(({}, usage, {}, usage, low, {}, low)):
            result, state = scanner.assess({}, state, {}, journal, boot="b", now=minute*60,
                                           wall=minute*60+1000, skipped=0)
            observed.append([row["details"]["active"] for row in result.metrics
                             if row["name"] == "service.resource.completed_memory_peak_mib"])
        self.assertEqual(observed, [[], [], [], [True], [True], [], [False]])

    def test_idle_leaf_does_not_hide_a_busy_disk(self):
        devices = {"8:0", "8:16"}
        active = "8:0 rios=6100 wios=1 rbytes=4096 wbytes=128"
        for idle in ("8:16", "8:16 use_delay=1 delay_nsec=42"):
            with self.subTest(idle=idle):
                ops, size = scanner.block_counters(f"{active}\n{idle}\n", devices)
                self.assertEqual(ops, {"8:0": 6101, "8:16": 0})
                self.assertEqual(size, {"8:0": 4224, "8:16": 0})
        with self.assertRaises(KeyError):
            scanner.block_counters("8:0 rios=1", devices)

    def test_walk_separates_users_and_counts_leaf_disks_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "cgroup"
            dev = Path(temp) / "block"
            (dev/"8:0/slaves").mkdir(parents=True)
            (dev/"252:0/slaves/sda").mkdir(parents=True)
            for name, device_id in (("zram0", "251:0"), ("ram0", "1:0")):
                backing = Path(temp) / name
                (backing / "slaves").mkdir(parents=True)
                (dev / device_id).symlink_to(backing, target_is_directory=True)
            for path in ("system.slice/web.service", "user.slice/user-1000.slice/user@1000.service/app.slice/web.service"):
                p = root/path
                p.mkdir(parents=True)
                (p/"cpu.stat").write_text("usage_usec 1000\n")
                (p/"io.stat").write_text(
                    "8:0 rios=6 wios=2 rbytes=24576 wbytes=8192\n"
                    "252:0 rios=6 wios=2 rbytes=24576 wbytes=8192\n"
                    "251:0 rios=10000 wios=2 rbytes=40960000 wbytes=8192\n"
                    "1:0 rios=7 wios=2 rbytes=28672 wbytes=8192\n"
                )
            samples, skipped = scanner.read_cgroups(root, dev)
            self.assertEqual((set(samples), skipped), ({"system:web.service", self.unit}, 0))
            self.assertEqual(samples[self.unit]["io"], {"8:0": 8})
            self.assertEqual(samples[self.unit]["io_bytes"], {"8:0": 32768})
            self.assertNotIn("memory", samples[self.unit])

    def test_journal_filters_manager_identity_and_output_budget(self):
        event = {"_SYSTEMD_USER_UNIT": "init.scope", "_UID": "1000", "MESSAGE_ID": scanner.RESTART,
                 "USER_UNIT": "web.service"}
        untrusted = {**event, "_SYSTEMD_USER_UNIT": "web.service"}
        with patch.object(scanner, "external", return_value=SimpleNamespace(ok=True,
                          stdout="\n".join(map(json.dumps, (event, untrusted, {**event, "MESSAGE_ID": scanner.FAILED}))))) as call:
            boot = "00000000-0000-4000-8000-000000000001"
            counters = scanner.journal_window({}, 1000, 1060, boot=boot)[self.unit]
            self.assertEqual((counters["restarts"], counters["failed_runs"]), (1, 1))
            command = call.call_args.args[1]
            self.assertNotIn("-b", command)
            self.assertEqual(command[-1], "_BOOT_ID=" + boot.replace("-", ""))
            for option in ("--since=@1000.000000", "--until=@1060.000000",
                           "--reverse", "--lines=4097", "_COMM=systemd",
                           *("MESSAGE_ID=" + kind for kind in (scanner.USAGE, scanner.RESTART,
                                                              scanner.STARTED, scanner.FAILED))):
                self.assertIn(option, command)

    def test_journal_never_drops_the_boot_filter(self):
        response = SimpleNamespace(ok=True, stdout="")
        with patch.object(scanner, "external", return_value=response) as call:
            for boot in ("", "bad", "0" * 32):
                self.assertEqual(scanner.journal_window({}, 1000, 1060, boot=boot), {})
                self.assertIn("-b", call.call_args.args[1])


class SparseJobRecovery(unittest.TestCase):
    unit = "system:batch.service"
    boot = "2" * 32
    old_boot = "1" * 32

    def setUp(self):
        self.proof = {"active": True, "samples": 1, "value": 0, "boot_id": self.old_boot}
        self.db = Mock()
        self.db.query.return_value = [{"details_json": json.dumps(self.proof), "observed": 1100}]
        self.events = []
        for boot, invocation, ts in [(self.boot, "a", 87500), (self.old_boot, "b", 1080)]:
            common = {"UNIT": "batch.service", "_PID": "1", "INVOCATION_ID": invocation * 32,
                      "_BOOT_ID": boot, "__REALTIME_TIMESTAMP": str(ts * 1000000)}
            self.events += [dict(common, MESSAGE_ID=scanner.STARTED, JOB_RESULT="done"),
                            dict(common, MESSAGE_ID=scanner.SUCCESS)]

    def verify(self, events, unit=None, ok=True):
        response = SimpleNamespace(ok=ok, stdout="\n".join(map(json.dumps, events)))
        with patch.object(scanner, "external", return_value=response) as call:
            result = scanner.prior_completion_confirmed({}, self.db, unit or self.unit, self.boot, 87460, 87520)
        return result, call

    def test_completed_jobs_checked_in_distinct_windows_across_boots(self):
        confirmed, call = self.verify(self.events)
        self.assertTrue(confirmed)
        command = call.call_args.args[1]
        self.assertNotIn("-b", command)
        for option in ("--reverse", "--lines=4", "_COMM=systemd", "UNIT=batch.service", "_PID=1",
                       "MESSAGE_ID=" + scanner.RESTART, "MESSAGE_ID=" + scanner.FAILED,
                       "MESSAGE_ID=" + scanner.JOB_FAILED):
            self.assertIn(option, command)
        self.assertEqual(call.call_args.kwargs, {"timeout": 2, "max_output": 16384})
        user_events = [{**event, "_PID": "45", "_UID": "1000", "USER_UNIT": "batch.service",
                        "_SYSTEMD_USER_UNIT": "init.scope"} for event in self.events]
        confirmed, call = self.verify(user_events, "user:1000:batch.service")
        self.assertTrue(confirmed)
        self.assertIn("_UID=1000", call.call_args.args[1])
        self.assertFalse(self.verify(user_events, "user:1001:batch.service")[0])

    def test_rejects_disconnected_or_incomplete_evidence(self):
        self.assertFalse(self.verify(self.events, ok=False)[0])
        self.assertFalse(self.verify(self.events[:3])[0])
        self.assertFalse(self.verify([*self.events, self.events[0]])[0])
        self.assertFalse(self.verify(self.events[:2] * 2)[0])
        for index, field, value in [
                (0, "JOB_RESULT", "failed"), (0, "__REALTIME_TIMESTAMP", "87460000000"),
                (2, "__REALTIME_TIMESTAMP", "1190000000"), (2, "_BOOT_ID", self.boot),
                (2, "UNIT", "other.service"), (0, "_PID", "2"), (3, "INVOCATION_ID", "c" * 32),
                (1, "MESSAGE_ID", scanner.RESTART), (2, "MESSAGE_ID", scanner.FAILED)]:
            with self.subTest(index=index, field=field, value=value):
                events = self.events.copy()
                events[index] = {**events[index], field: value}
                self.assertFalse(self.verify(events)[0])
        duplicate = [*self.events[:2], *[dict(row, INVOCATION_ID="a" * 32) for row in self.events[2:]]]
        self.assertFalse(self.verify(duplicate)[0])
        for proof in ("invalid", "null", json.dumps({**self.proof, "value": 1})):
            self.db.query.return_value = [{"details_json": proof, "observed": 1100}]
            confirmed, call = self.verify(self.events)
            self.assertFalse(confirmed)
            call.assert_not_called()

    def test_only_a_new_clean_start_can_use_history(self):
        for activity, proof, expected in [
                ({}, True, []), ({"restarts": 1}, True, []), ({"failed_runs": 1}, True, [True]),
                ({"starts": 1, "failed_runs": 1}, True, [True]), ({"starts": 1, "restarts": 1}, True, [True]),
                ({"starts": 1}, False, [True]), ({"starts": 1}, True, [False])]:
            with self.subTest(activity=activity, proof=proof):
                history = self.db.query.return_value
                db = Mock()
                db.get_state.return_value = {"boot": self.boot, "wall": 87460, "mono": 2000,
                    "findings": {self.unit: {"failed_runs": {"open": True, "run": 0}}}}
                db.query.side_effect = [[{"device_id": self.unit, "name": "service.resource.failed_runs"}], history]
                journal = {self.unit: activity} if activity else {}
                response = SimpleNamespace(ok=proof, stdout="\n".join(map(json.dumps, self.events)))
                with (patch.object(scanner, "BOOT") as boot,
                      patch.object(scanner.time, "clock_gettime", return_value=2060),
                      patch.object(scanner.time, "time", return_value=87520),
                      patch.object(scanner, "read_cgroups", return_value=({"system:other.service": {"inode": 1}}, 0)),
                      patch.object(scanner, "journal_window", return_value=journal),
                      patch.object(scanner, "operator_identity", return_value=("u", Path("/tmp"), 1000)),
                      patch.object(scanner.unit_repairs, "in_fast_service", return_value=False),
                      patch.object(scanner, "external", return_value=response) as call):
                    boot.read_text.return_value = self.boot
                    result = scanner.collect_unit_resources("minute", {}, db)
                rows = [m["details"] for m in result.metrics if m["name"] == "service.resource.failed_runs"]
                self.assertEqual([r["active"] for r in rows], expected)
                self.assertEqual(call.call_count, int(activity == {"starts": 1}))
                if expected == [False]:
                    self.assertEqual(rows[0]["samples"], 2)
                    self.assertEqual(rows[0]["observation"], "two_completed_jobs")


class RepairRouting(unittest.TestCase):
    def test_one_repair_then_separate_recovery(self):
        from fedora_system_monitor.capsules.collectors import unit_repairs
        from fedora_system_monitor.capsules.collectors.model import CollectionResult
        from unittest.mock import Mock
        store = {}
        db = Mock()
        db.get_state.side_effect = lambda k, d, **kw: store.get(k, d)
        db.set_state.side_effect = lambda k, v, **kw: store.update({k: dict(v)})
        unit = "user:1000:" + unit_repairs.CLIPMD
        findings = {unit: {"restarts_min": {"open": True}}}
        result = CollectionResult("minute")
        with patch.object(unit_repairs, "operator_identity", return_value=("u", Path("/tmp"), 1000)), \
             patch.object(unit_repairs, "operator_external", return_value=SimpleNamespace(ok=True)) as start:
            for current in (findings, findings, {}):
                unit_repairs.reconcile(result, current, {}, db)
        self.assertEqual(start.call_count, 1)
        self.assertEqual([e["name"] for e in result.events],
                         ["unit_repair_owner_check", "unit_repair_resources_recovered"])
