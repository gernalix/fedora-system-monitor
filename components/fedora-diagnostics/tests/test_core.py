from __future__ import annotations

import tempfile
import unittest
from unittest import mock
from pathlib import Path

from fedora_diagnostics.collector import adaptive_step
from fedora_diagnostics.fan_analysis import _correlation, _fan_missing_at_end, _hot_slow_fan, _stats
from fedora_diagnostics.privacy import Sanitizer, scan_tree
from fedora_diagnostics.telemetry import Metrics, Reader, _atomic_write, _cpu_policy_metrics, _gpu_metrics, _name


class CoreTests(unittest.TestCase):
    def test_adaptive_step_is_bounded(self) -> None:
        self.assertEqual(adaptive_step(1), 15)
        self.assertEqual(adaptive_step(24), 30)
        self.assertEqual(adaptive_step(168), 120)
        self.assertEqual(adaptive_step(720), 600)

    def test_sanitizer_redacts_identifiers(self) -> None:
        sanitizer = Sanitizer("alice", "workstation", "/home/alice")
        text = sanitizer.text("alice workstation /home/alice aa:bb:cc:dd:ee:ff user@example.com 8.8.8.8")
        self.assertNotIn("alice", text)
        self.assertNotIn("workstation", text)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", text)
        self.assertNotIn("user@example.com", text)
        self.assertNotIn("8.8.8.8", text)

    def test_private_ip_is_kept(self) -> None:
        sanitizer = Sanitizer("alice", "workstation", "/home/alice")
        self.assertIn("192.168.1.10", sanitizer.text("peer 192.168.1.10"))

    def test_username_is_redacted_next_to_underscore(self) -> None:
        sanitizer = Sanitizer("alice", "workstation", "/home/alice")
        self.assertNotIn("ALICE", sanitizer.text("volume_ALICE_backup"))

    def test_secret_scan_omits_high_confidence_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            candidate = root / "candidate.txt"
            candidate.write_text("-----BEGIN PRIVATE KEY-----\nsecret\n", encoding="utf-8")
            findings = scan_tree(root)
            self.assertEqual(len(findings), 1)
            self.assertTrue(candidate.read_text().startswith("OMITTED:"))

    def test_telemetry_names_are_bounded_and_sanitized(self) -> None:
        self.assertEqual(_name("worker secret argument"), "worker_secret_argument")
        self.assertLessEqual(len(_name("x" * 100)), 48)

    def test_metric_output_is_valid_prometheus_text(self) -> None:
        metrics = Metrics()
        metrics.add("fedora_diag_test", 1, "test metric", process='name"quoted')
        rendered = metrics.render()
        self.assertIn('# TYPE fedora_diag_test gauge', rendered)
        self.assertIn('process="name\\"quoted"', rendered)

    def test_absent_optional_sysfs_is_nonfatal(self) -> None:
        reader = Reader()
        metrics = Metrics()
        with mock.patch.object(Path, "glob", return_value=[]):
            _cpu_policy_metrics(reader, metrics)
            _gpu_metrics(reader, metrics)
        self.assertEqual(reader.errors, [])

    def test_unreadable_sysfs_style_file_is_recorded(self) -> None:
        reader = Reader()
        with mock.patch.object(Path, "read_text", side_effect=PermissionError("denied")):
            self.assertIsNone(reader.text(Path("/sys/example")))
        self.assertEqual(len(reader.errors), 1)

    def test_atomic_writer_refuses_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "target"
            target.write_text("safe", encoding="utf-8")
            link = root / "link"
            link.symlink_to(target)
            with self.assertRaises(RuntimeError):
                _atomic_write(link, "unsafe", 0o600)
            self.assertEqual(target.read_text(), "safe")

    def test_fan_statistics_and_correlation(self) -> None:
        self.assertEqual(_stats([1, 2, 3, 4])["maximum"], 4)
        left = [{"timestamp": i, "value": i, "labels": {}} for i in range(5)]
        right = [{"timestamp": i, "value": i * 2, "labels": {}} for i in range(5)]
        self.assertAlmostEqual(_correlation(left, right)["pearson_r"], 1.0)

    def test_hot_cpu_requires_paired_thinkpad_tachometer_measurement(self) -> None:
        cpu = [{"timestamp": 1, "value": 93}, {"timestamp": 2, "value": 96}]
        self.assertIsNone(_hot_slow_fan(cpu, [{"timestamp": 3, "value": 0}]))
        self.assertIsNone(_hot_slow_fan(cpu, [{"timestamp": 2, "value": 5080}]))
        self.assertEqual(_hot_slow_fan(cpu, [{"timestamp": 1, "value": 500}])["severity"], "warning")
        self.assertEqual(_hot_slow_fan(cpu, [{"timestamp": 2, "value": 0}])["severity"], "critical")

    def test_lost_tachometer_is_reported_even_if_earlier_samples_exist(self) -> None:
        item = {
            "status": "success",
            "params": {"start": "123.987", "end": "154.987"},
            "response": {"result": [{"values": [[123.987, "5080"], [138.987, "5000"]]}]},
        }
        self.assertTrue(_fan_missing_at_end(item, 15))
        item["response"]["result"][0]["values"].append([153.987, "0"])
        self.assertFalse(_fan_missing_at_end(item, 15))


if __name__ == "__main__":
    unittest.main()
