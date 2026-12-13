"""Recovery evidence and Kuma transitions for the Fedora Host endpoint."""

from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fedora_system_monitor.capsules import graphics_incident as graphics
from fedora_system_monitor.capsules.alerting import AlertSignal
from fedora_system_monitor.capsules.database import Database
from fedora_system_monitor.capsules.notifications import NotificationResult
from fedora_system_monitor.capsules.runtime import coordinator


class ReplacementShellTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.clock = datetime(2026, 11, 10, 10, 0, tzinfo=timezone.utc)
        self.last = (self.clock - timedelta(hours=1)).isoformat()
        self.details = {"component": "gnome-shell", "trigger": "pid_disappeared",
                        "previous_pids": [100], "current_pids": []}
        stack.enter_context(patch.object(graphics, "_now_utc", return_value=self.clock))
        self.session = stack.enter_context(patch.object(graphics, "_active_wayland_session", return_value=True))
        self.running = stack.enter_context(patch.object(graphics, "_system_state_allows_incident", return_value=True))
        self.pids = stack.enter_context(patch.object(graphics, "_shell_pids", return_value={202}))
        self.bus = stack.enter_context(patch.object(graphics, "_shell_bus_call", side_effect=["u 202", "", "u 202"]))
        self.proc = stack.enter_context(patch.object(graphics, "Path")).return_value.__truediv__.return_value
        self.node = self.proc.__truediv__.return_value
        self.command = stack.enter_context(patch.object(graphics, "_user_command", return_value=["verify"]))
        self.exe = stack.enter_context(patch.object(
            graphics, "_run", return_value={"ok": True, "stdout": "/usr/bin/gnome-shell"},
        ))
        self.node.read_text.return_value = "202 (gnome-shell) S " + "0 " * 18 + "100000"
        stack.enter_context(patch.object(graphics.os, "sysconf", return_value=100))
        stack.enter_context(patch.object(graphics.time, "time", return_value=self.clock.timestamp()))
        self.uptime = stack.enter_context(patch.object(graphics.time, "clock_gettime", return_value=2000))

    def check(self):
        return graphics.responsive_replacement_shell("operator", self.last, self.details)

    def test_responding_stable_new_shell(self):
        self.assertEqual(self.check(), 202)
        self.assertEqual(self.bus.call_count, 3)
        self.session.assert_called_once_with("operator")

    def test_unprivileged_collector_verifies_executable_as_session_owner(self):
        self.node.resolve.side_effect = PermissionError
        self.assertEqual(self.check(), 202)
        self.node.resolve.assert_not_called()
        self.command.assert_called_once_with("operator", ["/usr/bin/readlink", "-e", str(self.node)])
        self.exe.assert_called_once_with(["verify"], timeout=2)

    def test_unverified_executable_keeps_the_alert_open(self):
        for result in ({"ok": False}, {"ok": True, "stdout": "/tmp/gnome-shell"}):
            self.exe.return_value = result
            self.assertIsNone(self.check())
        self.command.return_value = None
        self.assertIsNone(self.check())
        self.bus.assert_not_called()

    def test_pid_already_attributed_to_the_replacement(self):
        self.uptime.return_value = 4602
        self.assertIsNone(self.check())
        self.details.update(trigger="pid_changed", current_pids=[202])
        self.assertEqual(self.check(), 202)

    def test_incomplete_or_ambiguous_session_never_recovers(self):
        for mock, value in ((self.running, False), (self.session, False), (self.session, None),
                            (self.pids, set()), (self.pids, {202, 203}), (self.uptime, 1100)):
            original = mock.return_value
            mock.return_value = value
            self.assertIsNone(self.check())
            mock.return_value = original
        self.node.read_text.side_effect = FileNotFoundError
        self.assertIsNone(self.check())
        self.bus.assert_not_called()

    def test_timeout_or_changed_bus_owner_never_recovers(self):
        for responses in ([None], ["u 203"], ["u 202", None], ["u 202", "", "u 203"]):
            self.bus.side_effect = responses
            self.assertIsNone(self.check())

    def test_fresh_or_invalid_incident_is_untouched(self):
        for self.last in ("", "2026-01-02T00:00:00", self.clock.isoformat(), "malformed"):
            self.assertIsNone(self.check())
        self.session.assert_not_called()


class ShellBusTests(unittest.TestCase):
    def test_dbus_probe_cannot_start_shell(self):
        with patch.object(graphics, "_user_command", return_value=["stub"]) as command, \
                patch.object(graphics, "_run", return_value={"ok": True, "stdout": ""}):
            self.assertEqual(graphics._shell_bus_call("operator", "org.gnome.Shell"), "")
        self.assertIn("--auto-start=no", command.call_args.args[1])


class HostRecoveryTests(unittest.TestCase):
    key = "event:desktop_compositor_failure:desktop-compositor"

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.db = Database(Path(root.name) / "monitor.sqlite3")
        self.addCleanup(self.db.close)
        self.cfg = {"monitor": {"operator_user": "test-operator", "lock_path": str(Path(root.name) / "lock")}}
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.probe = stack.enter_context(patch.object(coordinator, "responsive_replacement_shell", return_value=202))
        self.send = stack.enter_context(patch.object(
            coordinator, "send_category_heartbeat",
            return_value=NotificationResult("uptime-kuma", "system", True, True, "sent"),
        ))

    def incident(self, source="compositor-watch"):
        self.db.open_alert_transition(
            self.key, category="graphics", name="desktop_compositor_failure", severity="critical",
            source=source, device_id="desktop-compositor", details={"incident_id": "old", "trigger": "pid_changed"},
        )

    def recovery(self, scope="five_minute", events=(), healthy=True):
        return coordinator._derived_recoveries(
            self.db, events, scope=scope, collector_healthy=healthy, config=self.cfg,
        )

    def test_recovers_only_with_evidence_and_preserves_history(self):
        self.incident()
        self.probe.return_value = None
        self.assertEqual(self.recovery(), [])
        self.probe.return_value = 202
        self.assertEqual(len(coordinator._persist_signals(self.db, self.recovery(), self.cfg)), 1)
        self.assertEqual(self.probe.call_args.args[0], "test-operator")
        self.assertEqual(self.db.active_alerts(), [])
        row = self.db.query("SELECT status,details_json FROM alerts")[0]
        self.assertEqual(row["status"], "recovered")
        details = json.loads(row["details_json"])
        self.assertEqual(details["incident_id"], "old")
        self.assertEqual(details["replacement_pid"], 202)
        self.assertTrue(self.send.call_args.kwargs["healthy"])
        self.assertEqual(self.recovery(), [])

    def test_no_probe_for_absence_unhealthy_collection_or_fresh_incident(self):
        self.assertEqual(self.recovery(), [])
        self.incident()
        self.assertEqual(self.recovery(scope="minute"), [])
        self.assertEqual(self.recovery(healthy=False), [])
        self.assertEqual(self.recovery(events=[{"category": "graphics", "severity": "critical"}]), [])
        self.incident(source="gnome-shell")
        self.assertEqual(self.recovery(), [])
        self.probe.assert_not_called()

    def test_a_new_failure_during_probe_wins_even_on_same_row(self):
        self.incident()
        recovery = self.recovery()
        self.incident()
        self.assertFalse(coordinator._persist_signals(self.db, recovery, self.cfg))
        self.assertEqual(self.db.active_alerts()[0]["occurrence_count"], 2)
        self.send.assert_not_called()

    def test_new_alert_row_cannot_be_closed_by_old_probe(self):
        self.incident()
        recovery = self.recovery()
        self.db.recover_alert(self.key)
        self.incident()
        self.assertFalse(coordinator._persist_signals(self.db, recovery, self.cfg))
        self.assertEqual(len(self.db.active_alerts()), 1)
        self.send.assert_not_called()

    @staticmethod
    def alarm(key, active, severity="warning"):
        return AlertSignal(key, "temperature", "sensor.alarm", severity, active, key, "hwmon", key)

    def test_partial_recovery_does_not_reannounce_an_older_host_alert(self):
        persist = coordinator._persist_signals
        persist(self.db, [self.alarm("ram", True), self.alarm("ram2", True)], self.cfg)
        self.assertFalse(self.send.call_args.kwargs["healthy"])
        self.send.reset_mock()
        self.assertEqual(len(persist(self.db, [self.alarm("ram2", False)], self.cfg)), 1)
        self.send.assert_not_called()
        self.assertEqual([r["alert_key"] for r in self.db.active_alerts()], ["ram"])
        persist(self.db, [self.alarm("ram", False)], self.cfg)
        self.send.assert_called_once()
        self.assertTrue(self.send.call_args.kwargs["healthy"])

    def test_new_or_escalating_alarm_still_sends_a_failure(self):
        persist = coordinator._persist_signals
        persist(self.db, [self.alarm("a", True), self.alarm("b", True)], self.cfg)
        self.send.reset_mock()
        persist(self.db, [self.alarm("a", False), self.alarm("b", True, "critical")], self.cfg)
        self.send.assert_called_once()
        self.assertFalse(self.send.call_args.kwargs["healthy"])
        self.send.reset_mock()
        persist(self.db, [self.alarm("a", True)], self.cfg)
        self.send.assert_called_once()
        self.assertFalse(self.send.call_args.kwargs["healthy"])

    def test_unreported_remaining_failure_still_notifies(self):
        self.incident()
        coordinator._persist_signals(self.db, [self.alarm("ram", True)], self.cfg)
        self.db.set_state("endpoint:system", {"healthy": False, "alerts": [["ram", "warning"]]},
                          namespace="notification")
        self.send.reset_mock()
        coordinator._persist_signals(self.db, [self.alarm("ram", False)], self.cfg)
        self.send.assert_called_once()
        self.assertFalse(self.send.call_args.kwargs["healthy"])
