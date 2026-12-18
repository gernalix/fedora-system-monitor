"""Entirely synthetic timer managers and manager journal. No live unit or DB access."""
from __future__ import annotations

import hashlib
import base64
import io
import json
import runpy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout

from fedora_system_monitor import app
from fedora_system_monitor.capsules import timer_calendar as calendar
from fedora_system_monitor.capsules.runtime import coordinator
from fedora_system_monitor.capsules.timer_calendar import forecast, history, host, web


NOW = 1_800_000_000


def timer(**overrides):
    fixture = dict(scope="user", name="example.timer", state="active", sub="waiting", target="job.service",
                   relative=[], calendars=[], next=NOW + 20, last=NOW - 40, serviceSince=None,
                   serviceState="inactive", remains=False, history=None, defer=False, delay=0, offset=0,
                   accuracy=1, fixedDelay=False, persistent=True, lastDuration=None)
    return {**fixture, **overrides}


def project(**kw):
    row = timer(**kw)
    forecast.project(row, NOW, {})
    return row


class ManagerTests(unittest.TestCase):
    def test_multiple_relative_rules_and_mixed_civil_time(self):
        src = {
            "TimersMonotonic": ("{ OnUnitInactiveUSec=5min ; next_elapse=3h }\n"
                                "{ OnBootUSec=2min ; next_elapse=2min }"),
            "TimersCalendar": ("{ OnCalendar=Sun *-*-* 12:00:00 ; next_elapse=@123 }\n"
                               "{ OnCalendar=Mon *-*-* 12:00:00 ; next_elapse=@456 }"),
        }
        civil, relative = host.rules(src)
        self.assertEqual(len(civil), 2)
        self.assertEqual(relative, [["OnUnitInactive", 300], ["OnBoot", 120]])
        row = project(relative=relative, calendars=civil)
        self.assertEqual(row["kind"], "mixed")
        self.assertEqual(len(row["spans"]), 1)

    def test_intervals_and_no_fictitious_epoch(self):
        self.assertEqual(host.seconds("1d 1h 2min 3.125s 20ms 1µs"), 90123.145001)
        self.assertEqual(host.seconds("0"), 0)
        for value in ("", "infinity", "unparsed", "4"):
            self.assertIsNone(host.seconds(value))
        for value in (0, None, -1, 2**64 - 1):
            self.assertIsNone(host.micros(value))
        self.assertEqual(host.timestamp("@123.45"), 123.45)
        self.assertIsNone(host.timestamp("never"))

    @patch.object(host, "read")
    def test_next_combines_clocks_and_never_activates_disabled_timer(self, read):
        def fake(*args):
            self.assertEqual(args[:3], ("systemctl", "--user", "--no-pager"))
            self.assertNotIn("start", args)
            self.assertNotIn("unloaded.timer", args)
            self.assertFalse(any("ExecStart" in a or "Environment" in a for a in args))
            if "list-timers" in args:
                return json.dumps([dict(unit="loaded.timer", activates="job.service",
                                        next=(NOW+60)*10**6, last=0)])
            if "list-unit-files" in args:
                return json.dumps([dict(unit_file="unloaded.timer", state="masked")])
            if "list-units" in args:
                return json.dumps([dict(unit="loaded.timer", active="active")])
            if "loaded.timer" in args:
                return ("Id=loaded.timer\nUnit=job.service\nActiveState=active\n"
                        "NextElapseUSecRealtime=\nTimersMonotonic={ OnUnitActiveUSec=1min ; next_elapse=4h }\n"
                        "TimersMonotonic={ OnBootUSec=3s ; next_elapse=3s }\n")
            return ("Id=job.service\nType=oneshot\nActiveState=inactive\n"
                    "InactiveExitTimestampMonotonic=1000000\nInactiveEnterTimestampMonotonic=5500000\n")
        read.side_effect = fake
        active, inactive = host.inventory("user", [])
        self.assertEqual(active["next"], NOW+60)
        self.assertEqual(len(active["relative"]), 2)
        self.assertEqual(active["lastDuration"], 4.5)
        self.assertIsNone(inactive["next"])
        self.assertEqual(inactive["file"], "masked")

    def test_running_and_rebooted_duration(self):
        for state, end in (("activating", "12000"), ("inactive", "500")):
            props = dict(ActiveState=state, InactiveExitTimestampMonotonic="1000",
                         InactiveEnterTimestampMonotonic=end)
            self.assertIsNone(host.last_duration(props))

    @patch.object(calendar, "measure")
    @patch.object(calendar, "inventory", side_effect=[[timer(scope="system")], RuntimeError("private")])
    def test_partial_manager_is_visibly_incomplete(self, inventory, measure):
        data = calendar.snapshot()
        self.assertEqual(len(data["rows"]), 1)
        self.assertIn("Utente", data["notes"][0])
        self.assertNotIn("private", str(data))

    @patch.object(calendar, "inventory", side_effect=RuntimeError("unavailable"))
    def test_no_manager_is_an_error(self, inventory):
        with self.assertRaises(RuntimeError):
            calendar.snapshot()


class ForecastTests(unittest.TestCase):
    def test_repeated_autumn_hour_uses_utc(self):
        data = """Next elapse: Sun 2026-10-25 02:15:00 CEST
               (in UTC): Sun 2026-10-25 00:15:00 UTC
           Iteration #2: Sun 2026-10-25 02:15:00 CET
               (in UTC): Sun 2026-10-25 01:15:00 UTC"""
        a, b = forecast.parse_dates(data)
        self.assertEqual(b-a, 3600)

    @patch.object(forecast, "dates")
    def test_manager_overrides_randomized_first_and_duplicate_rules(self, dates):
        dates.return_value = ([NOW + 5, NOW + 65, NOW + 125, NOW + 185], False)
        row = project(calendars=["first", "second"], delay=30, accuracy=10)
        self.assertEqual(row["kind"], "variable")
        first, rest = row["spans"]
        self.assertEqual(first, dict(mode="manager", first=NOW+20, step=0, count=1))
        self.assertEqual(rest, dict(mode="calendar", first=NOW+65, step=60, count=3))

    def test_hourly_rule_has_168_occurrences(self):
        dates = [NOW + 20 + i*3600 for i in range(168)]
        with patch.object(forecast, "dates", return_value=(dates, False)):
            row = project(calendars=["hourly"])
        self.assertEqual(sum(r["count"] for r in row["spans"]), 168)

    def test_after_end_includes_duration_and_accumulating_delay(self):
        row = project(relative=[["OnUnitInactive", 60]], history=dict(p50=20, p95=30), delay=10)
        span = row["spans"][1]
        self.assertEqual((span["step"], span["first"], span["early"], span["late"]), (80, NOW+100, 60, 101))
        self.assertEqual(span["mode"], "estimate")
        self.assertLess(span["first"] + (span["count"]-1)*80, NOW + forecast.HORIZON)

    def test_active_cadence_keeps_start_and_respects_long_service(self):
        row = project(relative=[["OnUnitActive", 60]], history=dict(p50=20, p95=70))
        self.assertEqual(row["spans"][1]["step"], 60)
        self.assertTrue(row["notes"])

    def test_unknown_running_after_and_boot_only(self):
        for kwargs in (dict(sub="elapsed", relative=[["OnBoot", 120]]),
                       dict(sub="running", relative=[["OnUnitInactive", 30]]),
                       dict(state="inactive"), dict(state="failed")):
            self.assertEqual(project(next=None, **kwargs)["spans"], [])
        row = project(next=None, serviceSince=NOW-5, sub="running", history=dict(p50=3,p95=4),
                      relative=[["OnUnitInactive",30]])
        self.assertIsNone(row["next"])
        self.assertEqual(row["spans"][0]["mode"], "estimate")
        self.assertEqual(row["spans"][0]["first"], NOW+28)
        self.assertTrue(row["notes"])

    def test_no_duration_or_unexpandable_rule_preserves_known_next_only(self):
        unmeasured = project(relative=[["OnUnitInactive", 60]])
        self.assertEqual(len(unmeasured["spans"]), 1)
        with patch.object(forecast, "dates", side_effect=RuntimeError):
            failed = project(calendars=["changed"])
        self.assertEqual(len(failed["spans"]), 1)
        self.assertTrue(failed["notes"])

    def test_compression_respects_short_spring_day(self):
        stamps = [NOW, NOW+86400, NOW+169200, NOW+255600]
        self.assertEqual([s["first"]+i*s["step"] for s in forecast.compress(stamps)
                          for i in range(s["count"])], stamps)

    def test_beyond_horizon_not_scheduled(self):
        later = NOW + forecast.HORIZON
        row = project(relative=[["OnUnitActive", 60]], next=later)
        self.assertEqual(row["next"], later)
        self.assertEqual(row["spans"], [])


class HistoryTests(unittest.TestCase):
    @staticmethod
    def line(msg, tick, *, scope="user", boot="b", inv="a", uid="1000"):
        item = {"_BOOT_ID": boot*32, "MESSAGE_ID": msg, "__MONOTONIC_TIMESTAMP": tick * 10**6,
                "__REALTIME_TIMESTAMP": (NOW + tick) * 10**6}
        if scope == "user":
            item.update(_UID=uid, USER_UNIT="job.service", USER_INVOCATION_ID=inv*32,
                        _SYSTEMD_USER_UNIT="init.scope")
        else:
            item.update(_PID="1", UNIT="job.service", INVOCATION_ID=inv*32)
        return json.dumps(item)

    def test_pairing_is_scoped_monotonic_and_keeps_failures(self):
        lines = [self.line(history.STARTING, 1), self.line(history.STARTED, 5),
                 self.line(history.STARTING, 2, scope="system"), self.line(history.STARTED, 11, scope="system"),
                 self.line(history.STARTING, 12, inv="b"), self.line(history.JOB_FAILED, 15, inv="b"),
                 self.line(history.STARTING, 21, inv="c"), self.line(history.STARTED, 29, inv="c", boot="f"),
                 self.line(history.STARTED, 40, inv="c", uid="1001")]
        types = {"job.service": "oneshot"}
        user = history.pairs(reversed(lines), "user", types, 1000)
        system = history.pairs(lines, "system", types, 1000)
        result = history.stats(user["job.service"])
        self.assertEqual((result["count"], result["success"], result["p50"]), (2,1,4))
        self.assertEqual(history.stats(system["job.service"])["p50"], 9)

    def test_simple_started_is_not_finished(self):
        lines = [self.line(history.STARTED, 1), self.line(history.DEACTIVATED, 6)]
        result = history.pairs(lines, "user", {"job.service": "simple"}, 1000)
        self.assertEqual(result["job.service"], [(NOW+1, 5, False)])

    def test_percentile_and_coverage(self):
        self.assertIsNone(history.stats([]))
        data = history.stats([(NOW+i, i, True) for i in range(1,21)])
        self.assertEqual(data["p95"], 19)
        self.assertEqual(data["success"], 0)

    @patch.object(history, "read", return_value="")
    def test_journal_has_explicit_limits_and_no_message_body(self, read):
        history.measure([timer(serviceType="oneshot")], "user", NOW, [])
        self.assertEqual(read.call_count, 3)
        for args, kwargs in read.call_args_list:
            self.assertIn("--reverse",args)
            self.assertIn("USER_UNIT=job.service",args)
            self.assertTrue(any(x.startswith("--lines=") for x in args))
            self.assertNotIn("MESSAGE",history.FIELDS.split(","))
            self.assertIn("timeout",kwargs)


class LocalReportTests(unittest.TestCase):
    def test_user_launchers_do_not_replace_or_remove_another_writer(self):
        source = Path(__file__).resolve().parents[1] / "scripts"
        manage = runpy.run_path(str(source / "install-timer-calendar.py"))["manage"]
        executable = source / "fsm-timer-calendar"
        with tempfile.TemporaryDirectory() as root, redirect_stdout(io.StringIO()):
            home = Path(root)
            for action in ("install", "status", "install", "remove", "remove", "install"):
                self.assertEqual(manage(action, home, executable), 0)
            entry = home / ".local/share/applications/fsm-timer-calendar.desktop"
            entry.write_text("changed")
            for action in ("install", "remove"):
                with self.assertRaises(ValueError):
                    manage(action, home, executable)
            self.assertEqual(entry.read_text(), "changed")
            self.assertTrue((home / ".local/bin/fsm-timer-calendar").is_symlink())

    @patch.object(coordinator, "_load_runtime", side_effect=AssertionError("collector or DB access"))
    @patch.object(calendar, "snapshot", return_value={"now": NOW})
    def test_json_bypasses_production(self, snapshot, load_runtime):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(app.main(["timer-calendar","--json"]),0)
        self.assertEqual(json.loads(out.getvalue()), {"now": NOW})

    def test_report_script_hash_and_untrusted_data(self):
        raw = "</script><img src=x onerror=alert(1)>"
        text = web.render(dict(notes=[raw]))
        self.assertNotIn(raw, text)
        program = text.split("<script>")[1].split("</script>")[0]
        self.assertIn("sha256-" + base64.b64encode(hashlib.sha256(program.encode()).digest()).decode(),text)
        self.assertIn("default-src 'none'", text)
        self.assertNotIn(".innerHTML", program)

    def test_private_atomic_report_preserves_existing_symlink_target(self):
        with tempfile.TemporaryDirectory() as root, patch.object(Path,"home",return_value=Path(root)):
            dest = web.publish(dict(now=NOW))
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
            self.assertEqual(dest.parent.stat().st_mode & 0o777, 0o700)
            dest.unlink()
            local = Path(root) / "separate"
            local.write_text("unchanged")
            dest.symlink_to(local)
            self.assertEqual(web.publish(dict(now=NOW+1)),dest)
            self.assertEqual(local.read_text(),"unchanged")
            self.assertFalse(dest.is_symlink())

    def test_launch_opens_only_on_explicit_request(self):
        with patch.object(calendar, "snapshot",return_value={}), \
                patch.object(web, "publish",return_value=Path("/tmp/calendar name.html")), \
                patch.object(calendar.subprocess, "run") as call, redirect_stdout(io.StringIO()):
            call.return_value.returncode = 0
            self.assertEqual(calendar.execute(), 0)
            call.assert_not_called()
            self.assertEqual(calendar.execute(launch=True), 0)
            call.assert_called_once_with(["/usr/bin/gio","open","file:///tmp/calendar%20name.html"],check=False)
