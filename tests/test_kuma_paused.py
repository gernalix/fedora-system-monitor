"""Transport-only pauses. No reader, service manager or network is used."""

from copy import deepcopy
from datetime import datetime, timezone
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

from fedora_system_monitor.capsules import notifications as notify, service_health
from fedora_system_monitor.capsules.alerting import AlertSignal
from fedora_system_monitor.capsules.config import DEFAULT_CONFIG, load_config, validate_config


def key(unit):
    return service_health.service_monitor_key("user:" + unit + ".service")


PAUSES = {
    "discord_exporter": ("discord_exporter", key("discord-exporter-crawl")),
    "espanso": (key("espanso"),),
    "duplicate_photos_detector_watch": (key("duplicate-photos-detector-watch"),),
    "prompt_history_chatgpt_freshness": ("prompt_history_chatgpt_freshness",),
}
PAUSED = {name for targets in PAUSES.values() for name in targets}
OTHERS = {
    "system", "heartbeat", "storage", "network", "software", "services",
    key("github-autosync"), key("prompt-history-sync"), key("repo-integrator"),
    "internet_quality", "discord_exporter_copy", key("espanso") + "_copy",
}


class KumaPausedTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": ""}))
        self.config = deepcopy(DEFAULT_CONFIG)
        self.settings = self.config["notifications"]
        self.settings["kuma_paused_monitors"] = list(PAUSES)
        self.urls = {name: "https://example.invalid/" + name for name in PAUSED | OTHERS}
        self.reader = self.enterContext(mock.patch.object(
            notify, "_vault_kuma_data", return_value={"push": self.urls},
        ))
        self.push = self.enterContext(mock.patch.object(notify, "_push", return_value=(True, "delivered")))
        self.enterContext(notify.kuma_snapshot())

    def test_explicit_closed_list_only_and_invalid_input_never_echoed(self):
        self.assertEqual(validate_config(self.config), [])
        self.assertEqual(DEFAULT_CONFIG["notifications"]["kuma_paused_monitors"], [])
        for invalid in ("espanso", ["espanso", "espanso"], [123], [[]], ["*"],
                        ["system"], ["internet_quality"], [key("github-autosync")],
                        [key("prompt-history-sync")], ["discord_exporter_copy"], ["sensitive-test-value"]):
            with self.subTest(invalid=invalid):
                self.settings["kuma_paused_monitors"] = invalid
                errors = validate_config(self.config)
                self.assertTrue(any("kuma_paused_monitors" in e for e in errors))
                self.assertNotIn("sensitive-test-value", str(errors))

    def test_old_configuration_opts_out_and_file_selection_is_reversible(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        path = root / "configuration.toml"
        for extra, expected in (("", []), ('kuma_paused_monitors = ["espanso"]', ["espanso"]),
                                ("kuma_paused_monitors = []", [])):
            path.write_text("[notifications]\n" + extra + "\n")
            self.assertEqual(load_config(path)["notifications"]["kuma_paused_monitors"], expected)

    def test_independent_exact_destinations_and_default_and_rollback(self):
        for chosen in ([], *([name] for name in PAUSES), list(PAUSES), []):
            self.settings["kuma_paused_monitors"] = chosen
            paused = {item for name in chosen for item in PAUSES[name]}
            with self.subTest(chosen=chosen):
                self.assertEqual(notify.configured_push_keys(self.config), set(self.urls))
                status = notify.integration_status(self.config)
                self.assertTrue(status["configured"])
                self.assertEqual(status["categories"], sorted(self.urls))
                self.assertEqual(status.get("paused_locally", []), sorted(chosen))
                self.assertNotIn("example.invalid", str(status))
                for name in sorted(self.urls):
                    for healthy in (True, False):
                        self.push.reset_mock()
                        result = notify.send_named_heartbeat(
                            self.config, name, healthy=healthy, message="test", ping_ms=4,
                        )
                        if name in paused:
                            self.push.assert_not_called()
                            self.assertEqual(result, notify.NotificationResult(
                                "uptime-kuma", name, False, False, "paused locally",
                            ))
                        else:
                            self.assertTrue(result.delivered)
                            self.push.assert_called_once_with(
                                self.urls[name], up=healthy, message="test", ping_ms=4,
                                timeout=float(self.settings["timeout_seconds"]),
                            )
        self.reader.assert_called_once_with()

    def test_category_and_signals_do_not_redirect_discord_or_hide_services(self):
        self.settings["inverted_categories"] = ["discord_exporter", "storage"]
        for healthy in (True, False):
            result = notify.send_category_heartbeat(
                self.config, "discord_exporter", healthy=healthy, message="test",
            )
            self.assertFalse(result.attempted)
            self.assertEqual(result.status, "paused locally")
        self.push.assert_not_called()
        alerts = [AlertSignal(n, n, "test", "warning", True, "test", "test")
                  for n in ("discord_exporter", "service")]
        results = notify.notify_signals(alerts, self.config)
        self.assertEqual([r.status for r in results], ["paused locally", "delivered"])
        self.assertEqual(self.push.call_count, 1)
        self.assertEqual(self.push.call_args.args[0], self.urls["services"])
        self.assertFalse(self.push.call_args.kwargs["up"])
        notify.send_category_heartbeat(self.config, "storage", healthy=True, message="test")
        self.assertFalse(self.push.call_args.kwargs["up"])
        notify.send_heartbeat(self.config, healthy=False, message="test")
        self.assertEqual(self.push.call_args.args[0], self.urls["system"])
        self.assertFalse(self.push.call_args.kwargs["up"])

    def test_local_service_evaluation_unchanged_under_fanout(self):
        now = datetime(2026, 12, 19, tzinfo=timezone.utc)
        units = ["espanso", "duplicate-photos-detector-watch", "discord-exporter-crawl",
                 "github-autosync", "prompt-history-sync"]
        rows = [dict(device_id="user:" + unit + ".service", value=0, details_json="{}",
                     timestamp_utc=now.isoformat()) for unit in units]
        original = deepcopy(rows)
        db = mock.Mock(spec=["query"])
        db.query.return_value = rows
        self.config["services"]["retired"] = []
        with mock.patch.object(service_health, "_healthy", wraps=service_health._healthy) as check:
            results = service_health.send_service_heartbeats(self.config, db, now=now, collector_failed=True)
        self.assertEqual(check.call_count, len(rows))
        self.assertEqual(rows, original)
        db.query.assert_called_once()
        self.assertEqual([r.category for r in results], [key(unit) for unit in units])
        self.assertEqual([r.attempted for r in results], [False, False, False, True, True])
        self.assertEqual(self.push.call_count, 2)
        self.assertEqual({call.args[0] for call in self.push.call_args_list},
                         {self.urls[key(unit)] for unit in units[-2:]})
        self.assertTrue(all(not call.kwargs["up"] for call in self.push.call_args_list))
        self.reader.assert_called_once_with()

    def test_open_and_recovery_persist_without_false_delivery(self):
        from fedora_system_monitor.capsules.database import Database
        from fedora_system_monitor.capsules.runtime.coordinator import _persist_signals

        root = Path(self.enterContext(TemporaryDirectory()))
        self.config["monitor"]["lock_path"] = str(root / "test.lock")
        db = Database(root / "events.sqlite")
        self.addCleanup(db.close)
        with mock.patch.object(db, "mark_alert_notification", wraps=db.mark_alert_notification) as mark:
            for active in (True, False):
                signal = AlertSignal("key", "discord_exporter", "test", "warning", active, "test", "test")
                self.assertEqual(_persist_signals(db, [signal], self.config), [signal])
                self.assertEqual(len(db.active_alerts()), int(active))
                self.assertIsNone(db.get_state("endpoint:discord_exporter", None, namespace="notification"))
            mark.assert_not_called()
        self.assertEqual(len(db.query("SELECT * FROM events")), 2)
        self.push.assert_not_called()

    def test_active_http_errors_never_add_a_pause_and_missing_destinations_stay_missing(self):
        self.push.return_value = False, "HTTP 404"
        for _ in range(2):
            r = notify.send_named_heartbeat(self.config, key("github-autosync"), healthy=True, message="test")
            self.assertEqual((r.attempted, r.delivered, r.error), (True, False, "HTTP 404"))
        self.assertEqual(self.push.call_count, 2)
        del self.urls["discord_exporter"]
        missing = notify.send_category_heartbeat(self.config, "discord_exporter", healthy=False, message="test")
        self.assertEqual(missing.status, "not configured")
        self.assertEqual(self.settings["kuma_paused_monitors"], list(PAUSES))

    def test_visible_even_when_provider_unavailable(self):
        self.reader.side_effect = ValueError("unavailable")
        status = notify.integration_status(self.config)
        self.assertFalse(status["configured"])
        self.assertEqual(status["paused_locally"], sorted(PAUSES))
        self.assertEqual(notify.configured_push_keys(self.config), set())
        self.reader.assert_called_once_with()
        self.push.assert_not_called()
