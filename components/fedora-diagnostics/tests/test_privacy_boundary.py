"""Synthetic writer/scan/archive fixtures; no host collection or configuration."""
from collections import Counter, defaultdict
import csv
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from fedora_diagnostics.collector import DiagnosticsCollector, create_zip
from fedora_diagnostics.privacy import OMITTED, REDACTED, Sanitizer, scan_tree


class PrivacyBoundary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "stage" / "export"
        self.root.mkdir(parents=True)
        self.collector = DiagnosticsCollector.__new__(DiagnosticsCollector)
        self.collector.sanitizer = Sanitizer("fixture", "fixture-host", "/home/fixture")
        self.marker = "SYNTHETIC_ONLY_VALUE"

    def test_all_credential_representations_omitted_as_complete_values(self):
        forms = [
            "authorization:\n  credentials: " + self.marker,
            'authorization: {credentials: "' + self.marker + '"}',
            "credentials: |\n  " + self.marker + "\n  SECOND_SYNTHETIC_LINE",
            "credentials: >-\n  " + self.marker,
            "basic_auth:\n  username: test\n  password: '" + self.marker + " words'",
            'credentials: "x"',
            json.dumps({"credentials": self.marker}),
            json.dumps(json.dumps({"credentials": self.marker})),
            r'{"crede\u006etials":"' + self.marker + '"}',
            '"credentials": "<REDACTED>", "client_secret": "' + self.marker + '"',
            'credentials: "<REDACTED>,' + self.marker + '"',
            'credentials: <REDACTED>,' + self.marker,
            "Authorization: Basic " + self.marker,
            "oauth2:\n  client_secret: " + self.marker,
            "https://example.invalid/?access_token=" + self.marker,
        ]
        for value in forms:
            with self.subTest(value=value):
                self.assertEqual(self.collector.sanitizer.text(value), OMITTED)

    def test_nested_objects_preserve_valid_json_and_ordinary_labels(self):
        value = {"targets": [{"authorization": {"credentials": self.marker},
                              "credentials": self.marker, "process": "worker",
                              "token_count": 3, "peer": "192.168.1.10"}]}
        path = self.root / "targets.json"
        self.collector.safe_write_json(path, value)
        result = json.loads(path.read_text())["targets"][0]
        self.assertEqual(result["authorization"], REDACTED)
        self.assertEqual(result["credentials"], REDACTED)
        self.assertEqual(result["token_count"], 3)
        self.assertEqual(result["process"], "worker")
        self.assertEqual(result["peer"], "192.168.1.10")
        self.assertEqual(scan_tree(self.root), [])

    def test_late_manifest_stays_json_and_zip_omits_secret(self):
        self.collector.safe_write_text(self.root / "config.yml", "authorization:\n  credentials: " + self.marker)
        self.assertEqual(scan_tree(self.root), [])
        self.collector.safe_write_json(self.root / "manifest.json", {
            "status": "partial", "error": 'remote: credentials: "' + self.marker + '"',
            "commands": [{"exit": 1}], "credentials": self.marker})
        manifest = json.loads((self.root / "manifest.json").read_text())
        self.assertEqual(manifest["status"], "partial")
        self.assertEqual(manifest["error"], OMITTED)
        archive = self.base / "result.zip"
        create_zip(self.root, archive)
        with zipfile.ZipFile(archive) as handle:
            for name in handle.namelist():
                self.assertNotIn(self.marker.encode(), handle.read(name))
        self.assertEqual(archive.stat().st_mode & 0o777, 0o600)

    def test_final_scan_handles_escaped_csv_and_multiline_yaml(self):
        content = io.StringIO()
        csv.writer(content).writerow([json.dumps({"credentials": self.marker})])
        for name, value in [("labels.csv", content.getvalue()),
                            ("config.yml", "credentials: |\n  " + self.marker)]:
            (self.root / name).write_text(value)
        findings = scan_tree(self.root)
        self.assertEqual(len(findings), 2)
        for path in self.root.iterdir():
            self.assertTrue(path.read_text().startswith("OMITTED:"))

    def test_raw_prometheus_files_are_never_opened(self):
        c = self.collector
        c.start, c.end = 0, 1
        c.progress = Mock()
        c.command_report = Mock(return_value="fixture report\n")
        c.api = Mock(return_value={"status": "success", "data": {"activeTargets": []}})
        # Any read would fail, even if the original file contains an unfamiliar
        # credential scheme. All command/API boundaries are synthetic stubs.
        with patch.object(Path, "read_text", side_effect=AssertionError("raw file read")):
            c.collect_system(self.root)
        self.assertEqual(c.api.call_count, 1)
        for name in ("prometheus_config_sanitized.yml", "prometheus_rules.yml"):
            self.assertIn("intentionally not read", (self.root / "monitoring" / name).read_text())

    def test_actual_query_csv_and_raw_json_share_structured_policy(self):
        c = self.collector
        c.start, c.end, c.step = 0, 1, 15
        c.query_counts = Counter()
        c.required_query_failures = c.total_points = 0
        c.sample_values, c.series_values = defaultdict(list), defaultdict(list)
        c.earliest_sample = c.latest_sample = None
        c.warnings, c.query_log = [], []
        c.api = Mock(return_value={"status": "success", "data": {"result": [
            {"metric": {"__name__": "test_metric", "credentials": self.marker,
                        "process": "worker", "token_count": "3"}, "values": [[1, "2.5"]]}]}})
        definitions = self.base / "queries.json"
        definitions.write_text(json.dumps({"cpu": [{"id": "cpu", "promql": "up", "optional": True, "unit": "ratio"}]}))
        c.export_query_set(definitions, self.root / "metrics", "raw_queries.json")
        raw = (self.root / "metrics/raw_queries.json").read_text()
        self.assertNotIn(self.marker, raw)
        json.loads(raw)
        with (self.root / "metrics/cpu.csv").open() as handle:
            rows = list(csv.reader(handle))
        self.assertEqual(rows[1][-1], "2.5")
        labels = json.loads(rows[1][4])
        self.assertEqual(labels["credentials"], REDACTED)
        self.assertEqual(labels["process"], "worker")
        self.assertEqual(labels["token_count"], "3")
        self.assertEqual(scan_tree(self.root), [])


if __name__ == "__main__":
    unittest.main()
