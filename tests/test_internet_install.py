"""Rehearse file exchanges and safety stops without host access or sudo."""
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/deploy-internet-quality.py"))


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory()
        self.addCleanup(tree.cleanup)
        root = Path(tree.name)
        self.old = root / "lib"
        self.cfg = root / "config"
        self.stage = root / "stage"
        self.other = root / "saved"
        for lib, code in ((self.old, "previous"), (self.stage, "extended")):
            lib.mkdir()
            (lib / "component.py").write_text(code)
        self.cfg.write_bytes(b"[monitor]\n")
        self.other.write_bytes(self.cfg.read_bytes() + module["ENABLE"])
        self.rev = "a"*40
        self.args = self.old, self.cfg, self.stage, self.other, self.rev
        marker = self.stage / module["MARKER"]
        marker.write_text("\n".join([self.rev, module["digest"](self.stage), module["digest"](self.old)]))
        self.switch = module["switch"]

    def test_roundtrip_without_db_or_unit_changes(self):
        with patch.dict(self.switch.__globals__, validate=lambda *a, **k: None):
            self.switch(*self.args, rollback=False)
            self.assertTrue((self.old / module["MARKER"]).exists())
            self.assertIn(b"enabled = true", self.cfg.read_bytes())
            self.switch(*self.args, rollback=True)
        self.assertEqual(self.cfg.read_bytes(), b"[monitor]\n")
        self.assertEqual((self.old / "component.py").read_text(), "previous")

    def test_failed_validation_automatically_reverts_both(self):
        def fail(*args, **kwargs):
            raise RuntimeError("failed")
        with patch.dict(self.switch.__globals__, validate=fail), self.assertRaises(RuntimeError):
            self.switch(*self.args, rollback=False)
        self.assertEqual((self.old / "component.py").read_text(), "previous")
        self.assertNotIn(b"internet_quality", self.cfg.read_bytes())

    def test_do_not_silently_overwrite_other_operators(self):
        self.cfg.write_text("changed = true\n")
        with self.assertRaises(SystemExit):
            self.switch(*self.args, rollback=False)
        self.cfg.write_text("[monitor]\n")
        (self.old / "component.py").write_text("another release")
        with self.assertRaises(SystemExit):
            self.switch(*self.args, rollback=False)
        self.assertEqual((self.old / "component.py").read_text(), "another release")
