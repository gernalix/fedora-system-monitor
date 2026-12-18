from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fedora_system_monitor.capsules import collectors
from fedora_system_monitor.capsules.collectors import periodic
from fedora_system_monitor.capsules.alerting import evaluate_metric_alerts
from test_collectors import FakeDatabase


class FanMonitoringTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.hwmon = self.root / "sys/class/hwmon"
        self.hwmon.mkdir(parents=True)
        self.proc = self.root / "proc"
        self.boot = self.proc / "sys/kernel/random/boot_id"
        self.boot.parent.mkdir(parents=True)
        self.boot.write_text("boot-a")
        (self.proc / "loadavg").write_text("5.0 4.0 3.0 1/100 1")
        self.addCleanup(patch.stopall)
        patch.object(periodic, "SYS_ROOT", self.root / "sys").start()
        patch.object(periodic, "PROC_ROOT", self.proc).start()
        self.db = FakeDatabase()
        self.t0 = datetime(2026, 12, 2, tzinfo=timezone.utc)
        self.cpu = self.node("hwmon0", "k10temp", "cpu") / "temp1_input"
        self.cpu.write_text("95000")
        self.fan = self.node("hwmon1", "thinkpad", "ec") / "fan1_input"
        self.fan.write_text("5000")

    def node(self, name, chip, physical):
        target = self.root / "devices" / physical
        target.mkdir(parents=True, exist_ok=True)
        node = self.hwmon / name
        node.mkdir()
        (node / "device").symlink_to(target, target_is_directory=True)
        (node / "name").write_text(chip)
        return node

    def sample(self):
        return periodic.collect_fans("minute", {}, self.db).metrics

    def evaluate(self, seconds):
        return evaluate_metric_alerts(self.sample(), {}, self.db.get_state, self.db.set_state,
                                      now=self.t0 + timedelta(seconds=seconds))

    def test_minute_scope_and_hot_load_metadata(self):
        self.assertIn(("fans", periodic.collect_fans), collectors._COLLECTORS["minute"])
        rows = self.sample()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["name"], row["value"], row["cadence"]), ("fan.rpm", 5000, 60))
        self.assertEqual(row["details"]["cpu_temperature_c"], 95)
        self.assertEqual(row["details"]["cpu_load_1m"], 5)
        self.assertTrue(row["details"]["hot_at_high_observed_speed"])
        self.assertEqual(self.evaluate(0), [])

    def test_zero_on_unvalidated_acpi_is_informational(self):
        (self.node("hwmon2", "acpi_fan", "acpi") / "fan1_input").write_text("0")
        for t in (0, 60, 120, 180, 240):
            self.assertEqual(self.evaluate(t), [])
        acpi = next(r for r in self.sample() if r["details"]["chip"] == "acpi_fan")
        self.assertFalse(acpi["details"]["observed_rotating"])

    def test_thinkpad_all_ones_reading_is_unavailable_and_cannot_set_peak(self):
        self.fan.write_text("65535")
        self.assertEqual(self.sample(), [])
        self.fan.write_text("0")
        self.assertFalse(self.sample()[0]["details"]["observed_rotating"])
        self.fan.write_text("5000")
        self.sample()
        self.fan.write_text("65535")
        row = self.sample()[0]
        self.assertIsNone(row["value"])
        self.assertFalse(row["details"]["sensor_available"])
        self.assertEqual(row["details"]["observed_peak_rpm"], 5000)
        self.fan.write_text("4800")
        self.assertTrue(self.sample()[0]["details"]["hot_at_high_observed_speed"])

    def test_legacy_thinkpad_peak_relearns_without_losing_stall_detection(self):
        original = self.sample()[0]
        key = original["device_id"]
        known = self.db.get_state("fan.observed", {}, namespace="collector")
        known[key]["observed_peak_rpm"] = 65535
        self.db.set_state("fan.observed", known, namespace="collector")
        self.fan.write_text("0")
        row = self.sample()[0]
        self.assertTrue(row["details"]["observed_rotating"])
        self.assertEqual(row["details"]["observed_peak_rpm"], 0)
        for t in (0, 60):
            self.assertEqual(self.evaluate(t), [])
        self.assertEqual([s.severity for s in self.evaluate(120)], ["critical"])
        self.fan.write_text("5080")
        self.assertEqual([s.active for s in self.evaluate(180)], [False])
        self.assertEqual(self.db.get_state("fan.observed", {}, namespace="collector")[key]["observed_peak_rpm"], 5080)
        self.assertTrue(self.sample()[0]["details"]["hot_at_high_observed_speed"])

    def test_other_tachometers_keep_their_own_range(self):
        (self.node("hwmon2", "other", "other") / "fan1_input").write_text("65535")
        for _ in range(2):
            row = next(r for r in self.sample() if r["details"]["chip"] == "other")
            self.assertEqual(row["value"], 65535)
            self.assertEqual(row["details"]["observed_peak_rpm"], 65535)

    def test_hot_stall_requires_sustained_samples_and_recovers(self):
        self.evaluate(0)
        self.fan.write_text("0")
        self.assertEqual(self.evaluate(60), [])
        self.assertEqual(self.evaluate(120), [])
        signals = self.evaluate(180)
        self.assertEqual([(s.severity, s.active) for s in signals], [("critical", True)])
        self.cpu.write_text("93000")
        self.assertEqual([(s.severity, s.active) for s in self.evaluate(240)], [("critical", True)])
        self.fan.write_text("1200")
        self.assertEqual([(s.severity, s.active) for s in self.evaluate(300)], [("critical", False)])
        self.cpu.write_text("45000")
        self.fan.write_text("0")
        self.assertEqual(self.evaluate(360), [])

    def test_slow_fan_warning_requires_three_minutes(self):
        self.evaluate(0)
        self.cpu.write_text("91000")
        self.fan.write_text("400")
        for t in (60, 120, 180):
            self.assertEqual(self.evaluate(t), [])
        self.assertEqual([(s.severity, s.active) for s in self.evaluate(240)], [("warning", True)])
        self.fan.write_text("550")
        self.assertEqual([(s.severity, s.active) for s in self.evaluate(300)], [("warning", True)])
        self.fan.write_text("650")
        self.assertEqual([(s.severity, s.active) for s in self.evaluate(360)], [("warning", False)])

    def test_absence_or_invalid_read_is_null_not_stall(self):
        self.evaluate(0)
        self.fan.write_text("garbage")
        row = self.sample()[0]
        self.assertIsNone(row["value"])
        self.assertEqual(row["outcome"], "error")
        self.fan.unlink()
        for t in (60, 120, 180):
            self.assertEqual(self.evaluate(t), [])
        signals = self.evaluate(240)
        self.assertEqual([(s.severity, s.active) for s in signals], [("warning", True)])
        self.assertIn("unavailable", signals[0].message)
        self.fan.write_text("5000")
        self.assertEqual([(s.severity, s.active) for s in self.evaluate(300)], [("warning", False)])

    def test_gap_reboot_and_missing_cpu_restart_pending_evidence(self):
        self.evaluate(0)
        self.fan.write_text("0")
        self.assertEqual(self.evaluate(60), [])
        self.assertEqual(self.evaluate(600), [])
        self.boot.write_text("boot-b")
        self.assertEqual(self.evaluate(660), [])
        self.cpu.unlink()
        self.assertEqual(self.evaluate(720), [])
        self.cpu.write_text("95000")
        self.assertEqual(self.evaluate(780), [])
        self.assertEqual(self.evaluate(840), [])
        self.assertEqual([(s.severity, s.active) for s in self.evaluate(900)], [("critical", True)])
        self.cpu.unlink()
        self.assertEqual(self.evaluate(960), [])  # unknown is not a recovery

    def test_same_physical_channel_deduplicates_but_distinct_channels_remain(self):
        original = self.sample()[0]["device_id"]
        other = self.node("hwmon2", "thinkpad", "ec")
        (other / "fan1_input").write_text("5000")
        (other / "fan2_input").write_text("5000")
        self.assertEqual(len(self.sample()), 2)
        self.fan.parent.rename(self.hwmon / "hwmon9")
        self.assertIn(original, [r["device_id"] for r in self.sample()])

    def test_missing_to_slow_does_not_inherit_duration(self):
        self.evaluate(0)
        self.fan.unlink()
        self.assertEqual(self.evaluate(60), [])
        self.assertEqual(self.evaluate(120), [])
        self.fan.write_text("400")
        self.assertEqual(self.evaluate(180), [])
        self.assertEqual(self.evaluate(240), [])
        self.assertEqual(self.evaluate(300), [])
        self.assertEqual([(s.severity, s.active) for s in self.evaluate(360)], [("warning", True)])
