from __future__ import annotations

import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from fedora_system_monitor.capsules.notifications import NotificationResult
from fedora_system_monitor.capsules.runtime.coordinator import _collect_command


class _FakeDatabase:
    def __init__(self, root: Path) -> None:
        self.path = root / "monitor.sqlite3"
        self._state: dict[str, object] = {}
        self.alerts: list[dict[str, object]] = []

    def active_alerts(self) -> list[dict[str, object]]:
        return self.alerts

    def get_state(self, key: str, default: object = None, *, namespace: str = "runtime") -> object:
        del namespace
        return self._state.get(key, default)

    def set_state(self, key: str, value: object, *, namespace: str = "runtime") -> None:
        del namespace
        self._state[key] = value


class StorageHeartbeatPolicyTests(unittest.TestCase):
    def test_deadline_failure_identifies_the_scope_even_with_no_disk_alerts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = _FakeDatabase(root)
            config = {"monitor": {"lock_path": str(root / "collector.lock")}}
            result = {"scope": "minute", "outcome": "error", "duration_ms": 45000,
                      "subprocess": {"timed_out": True, "stderr": "private"}}
            sent = NotificationResult("uptime-kuma", "fixture", True, False, "test")
            with (
                patch("fedora_system_monitor.capsules.runtime.coordinator._run_isolated_scope", return_value=result),
                patch("fedora_system_monitor.capsules.runtime.coordinator.send_category_heartbeat",
                      return_value=sent) as heartbeat,
            ):
                _collect_command(Namespace(scope="minute"), config, database)
            self.assertEqual(heartbeat.call_count, 4)
            for call in heartbeat.call_args_list:
                self.assertFalse(call.kwargs["healthy"])
                self.assertIn("collector failed (minute timeout)", call.kwargs["message"])
                self.assertNotIn("complete", call.kwargs["message"])
                self.assertNotIn("private", call.kwargs["message"])

    def test_minute_collection_keeps_storage_push_alive(self) -> None:
        """Storage DOWN uses Kuma retry_interval=180s, so minute runs must refresh it."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = _FakeDatabase(root)
            config = {"monitor": {"lock_path": str(root / "collector.lock")}}
            calls: list[tuple[str, bool, str]] = []

            def fake_collect(*_: object, **__: object) -> dict[str, object]:
                return {"outcome": "ok", "duration_ms": 25}

            def fake_heartbeat(
                _: object,
                category: str,
                *,
                healthy: bool,
                message: str,
                ping_ms: int | None = None,
            ) -> NotificationResult:
                del ping_ms
                calls.append((category, healthy, message))
                return NotificationResult("uptime-kuma", category, True, False, "test")

            with (
                patch("fedora_system_monitor.capsules.runtime.coordinator._run_isolated_scope", fake_collect),
                patch("fedora_system_monitor.capsules.runtime.coordinator.send_category_heartbeat", fake_heartbeat),
            ):
                output = _collect_command(Namespace(scope="minute"), config, database)  # type: ignore[arg-type]

        categories = {category for category, _, _ in calls}
        self.assertEqual(categories, {"network", "services", "storage", "system"})
        self.assertEqual(output["results"][0]["outcome"], "ok")
        storage = [call for call in calls if call[0] == "storage"]
        self.assertEqual(len(storage), 1)
        self.assertTrue(storage[0][1])
        self.assertEqual(storage[0][2], "storage: collectors complete; active alerts=0")

    def test_slow_daily_does_not_block_minute_but_serializes_daily(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = _FakeDatabase(root)
            config = {"monitor": {"lock_path": str(root / "collector.lock")}}
            daily_entered = threading.Event()
            release_daily = threading.Event()
            daily_calls = []

            def collect(_, scope, *__):
                if scope == "daily":
                    daily_calls.append(scope)
                    daily_entered.set()
                    if not release_daily.wait(3):
                        raise AssertionError("daily test was not released")
                return {"outcome": "ok", "duration_ms": 25}

            with (
                patch("fedora_system_monitor.capsules.runtime.coordinator._run_isolated_scope", collect),
                patch("fedora_system_monitor.capsules.runtime.coordinator.send_category_heartbeat",
                      return_value=NotificationResult("uptime-kuma", "test", False, False, "test")),
                ThreadPoolExecutor(max_workers=3) as pool,
            ):
                first = pool.submit(_collect_command, Namespace(scope="daily"), config, database)
                try:
                    self.assertTrue(daily_entered.wait(1))
                    second = pool.submit(_collect_command, Namespace(scope="daily"), config, database)
                    minute = pool.submit(_collect_command, Namespace(scope="minute"), config, database)
                    self.assertEqual(minute.result(timeout=1)["results"][0]["outcome"], "ok")
                    self.assertEqual(len(daily_calls), 1)
                    self.assertFalse(second.done())
                finally:
                    release_daily.set()
                first.result(timeout=2)
                second.result(timeout=2)
                self.assertEqual(len(daily_calls), 2)

    def test_system_alert_does_not_create_push_heartbeat_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = _FakeDatabase(root)
            database.alerts = [
                {
                    "alert_key": "sensor.alarm:spd5118:sensor_1",
                    "category": "temperature",
                    "name": "sensor.alarm",
                    "severity": "warning",
                }
            ]
            config = {"monitor": {"lock_path": str(root / "collector.lock")}}
            calls: list[tuple[str, bool, str]] = []

            def fake_collect(*_: object, **__: object) -> dict[str, object]:
                return {"outcome": "ok", "duration_ms": 25}

            def fake_heartbeat(
                _: object,
                category: str,
                *,
                healthy: bool,
                message: str,
                ping_ms: int | None = None,
            ) -> NotificationResult:
                del ping_ms
                calls.append((category, healthy, message))
                return NotificationResult("uptime-kuma", category, True, True, "delivered")

            with (
                patch("fedora_system_monitor.capsules.runtime.coordinator._run_isolated_scope", fake_collect),
                patch("fedora_system_monitor.capsules.runtime.coordinator.send_category_heartbeat", fake_heartbeat),
            ):
                _collect_command(Namespace(scope="minute"), config, database)  # type: ignore[arg-type]

        system = [call for call in calls if call[0] == "system"]
        self.assertEqual(len(system), 1)
        self.assertTrue(system[0][1])
        self.assertEqual(system[0][2], "system: collectors complete; active alerts=1")


if __name__ == "__main__":
    unittest.main()
