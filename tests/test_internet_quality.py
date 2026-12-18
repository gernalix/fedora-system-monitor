"""Synthetic local probes and v8 history; no network or delivery allowed."""
from __future__ import annotations

from argparse import Namespace
from contextlib import ExitStack, redirect_stdout
from copy import deepcopy
from datetime import datetime, timezone
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import MagicMock, patch
from zoneinfo import ZoneInfo

from fedora_system_monitor.app import main
from fedora_system_monitor.capsules.collectors import periodic
from fedora_system_monitor.capsules.collectors.model import CollectionResult
from fedora_system_monitor.capsules.command import CommandResult, exclusive_lock
from fedora_system_monitor.capsules.config import load_config, validate_config
from fedora_system_monitor.capsules.database import Database
from fedora_system_monitor.capsules.internet import (
    budget, collect, delivery, diagnosis, history, incidents, probes, report, transfer,
)
from fedora_system_monitor.capsules.internet.settings import DAY, MIB, NAMESPACE, TARGETS
from fedora_system_monitor.capsules.notifications import NotificationResult
from fedora_system_monitor.capsules.runtime import coordinator


NOW = int(datetime(2026, 12, 12, 12, 3, 5, tzinfo=timezone.utc).timestamp())
IDENTITY = {"id": "test", "network": "profile", "interface": "wlp0", "link": "wifi",
            "identified": True, "routes": ["tun0"] * 3, "tunnel": True,
            "expressvpn": "connected", "metered": "no", "router_vpn": "unverified"}


def train(received=30, sent=30, ms=20):
    return {"received": received, "sent": sent, "ms": ms if received else None,
            "jitter_ms": 3 if received > 1 else None}


def minute(count=3, ms=20, identity=IDENTITY):
    return {"path": identity, "gateway": train(6, 6, 2), "interval": 60,
            "reachable": count, "tcp_ms": ms if count else None,
            "probe_estimate_bytes": 7680, "wifi_connected": True,
            "targets": {key: {"tcp_ms": ms if i < count else None,
                              "icmp": train(6 if i < count else 0, 6), "icmp_ok": i < count}
                        for i, key in enumerate(TARGETS)}}


def detail(received=30, identity=IDENTITY):
    targets = {key: train(received) for key in TARGETS}
    return {"path": identity, "targets": targets, "dns": [{"ok": True}] * 2,
            "gateway": train(ms=2), "radio": {"signal_dbm": -42}, "rates": {},
            "probe_estimate_bytes": 4000, "dns_ms": 20, "tcp_ms": 25, **probes.loss_summary(targets, 24)}


def speed(at=NOW, down=80., up=40., alternate=False, identity=IDENTITY):
    return {"path": identity, "at": at, "status": "ok", "diagnostic": alternate,
            "server": "amsterdam-94" if alternate else "frankfurt-105",
            "download": {"mbps": down, "quality": "valid", "loaded_ms": 32},
            "upload": {"mbps": up, "quality": "valid", "loaded_ms": 35},
            "idle_ms": 20, "seconds": 3, "download_bytes": 7*MIB, "upload_bytes": 5*MIB,
            "payload": 12*MIB, "charged": 15*MIB, "underlay": 14*MIB}


class QualityTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.cfg = load_config(None)
        self.cfg["monitor"].update(lock_path=str(base/"fsm.lock"), database_path=str(base/"test.db"))
        self.p = self.cfg["internet_quality"]
        self.p.update(enabled=True, telegram=True, kuma=True)
        self.db = Database(base/"test.db")
        self.addCleanup(self.db.close)
        self.ref = {}
        for key, value in (("tcp_ms", 20), ("gateway_ms", 2), ("dns_ms", 20), ("loss_pct", 0), ("jitter_ms", 2)):
            self.ref[key] = {"n": 48, "ready": True, "median": value, "mad": 1}
        self.ref[self.p["primary"]] = {
            k: {"n": 30, "ready": True, "median": v, "mad": 2}
            for k, v in (("download", 80), ("upload", 40))}
        self.assertFalse(validate_config(self.cfg))

    def store(self, at, m=None, d=None, s=None, analyze=True):
        rows = []
        for name, cadence, sample in ((collect.MINUTE, 60, m), (collect.DETAIL, 300, d), (collect.SPEED, 3600, s)):
            if sample:
                rows.append(collect.metric(cadence, name, 1, None, sample))
        self.db.insert_metrics(rows, collected_at=collect.utc(at))
        if analyze:
            with patch.object(history, "baseline", return_value=self.ref):
                incidents.process(self.db, self.cfg, rows, at)

    def state(self):
        return self.db.get_state("decision", {}, namespace=NAMESPACE)

    def test_bad_configuration_fails_before_network(self):
        for key, bad in (("ping_count", True), ("max_test_mib", 1), ("detail_seconds", 302),
                         ("primary", "http://local.invalid"), ("primary", self.p["secondary"]),
                         ("speed_timeout_seconds", 999), ("monthly_gb", float("nan")),
                         ("critical_drop_percent", 30), ("baseline_days", 1), ("minute_seconds", 300)):
            other = deepcopy(self.cfg)
            other["internet_quality"][key] = bad
            self.assertTrue(validate_config(other), key)

    def test_sample_loss_jitter_and_invalid_ping_output(self):
        lines = ("icmp_seq=1 ttl=1 time=3.0 ms\nicmp_seq=2 ttl=1 time=9.0 ms\n"
                 "icmp_seq=4 ttl=1 time=99.0 ms\n4 packets transmitted, 3 received, 25% packet loss\n")
        with patch.object(probes, "external", return_value=CommandResult((), 0, lines, "", 1)) as ping:
            t = probes.ping({}, "192.0.2.1", 4)
            self.assertEqual(t["jitter_ms"], 6)
            self.assertEqual(t["ms"], 9)
            self.assertNotIn("-w", ping.call_args.args[1])
            self.assertIsNone(probes.ping({}, "192.0.2.1", 3))
        self.assertIsNone(probes.ping({}, "untrusted", 1))
        self.assertFalse(probes.loss_summary({"a": t, "b": None}, 20)["sufficient"])
        self.assertIsNone(probes.loss_summary({"a": None}, 20)["loss_pct"])

    def test_fixed_three_tcp_and_icmp_targets_no_extra_legacy_check(self):
        with patch.object(probes, "path", return_value=IDENTITY), patch.object(
            probes, "tcp", return_value=(17., "ok")) as tcp, patch.object(
            probes, "ping", return_value=train(6, 6)) as ping:
            result = CollectionResult("minute")
            collect.essential(result, self.cfg, self.db, {})
        self.assertEqual(tcp.call_count, 3)
        self.assertEqual(ping.call_count, 4)
        self.assertEqual({call.args[0] for call in tcp.call_args_list}, set(TARGETS.values()))
        self.assertEqual(sum(m["name"] == "network.internet_reachable" for m in result.metrics), 1)

    def test_window_does_not_mix_networks(self):
        previous = [minute() for _ in range(5)] + [minute(0, identity={**IDENTITY, "id": "other"})]
        with patch.object(probes, "path", return_value=IDENTITY), patch.object(
            probes, "resolve", return_value={"ok": True, "ms": 15}), patch.object(probes, "radio", return_value={}):
            d = probes.detail(self.cfg, {}, {}, previous)
        self.assertEqual((d["sent"], d["received"]), (90, 90))
        self.assertTrue(d["sufficient"])
        self.assertEqual(d["dns_ms"], 15)

    def test_baseline_excludes_outlier_missing_and_future(self):
        zone = ZoneInfo("Europe/Copenhagen")
        values = [(NOW-i*3600, 20+i%3) for i in range(1, 41)]
        values += [(NOW-43*3600, 4400), (NOW, 0), (NOW-3, None), (NOW-20*DAY, 0)]
        result = history.reference(values, NOW, self.p, zone)
        self.assertEqual((result["n"],result["excluded"]), (40,1))
        self.assertTrue(result["ready"])
        self.assertEqual(result["median"],21)
        self.assertIn("p95",result)
        self.assertFalse(history.reference(values[:7], NOW, self.p, zone)["ready"])

    def test_seasonality_and_sustained_drift(self):
        zone = timezone.utc
        points = [(NOW-i*3600, 100.) for i in range(1, 14*24)]
        b = history.reference(points, NOW, self.p, zone)
        self.assertEqual(b["mode"],"4h")
        over_month = [(NOW-i*3600,100) for i in range(1, 56*24)]
        self.assertEqual(history.reference(over_month,NOW,{**self.p,"baseline_days":56},zone)["mode"],"weekday_4h")
        for tail, mode in [([73,69,66],"progressive"), ([75,75,75],"shift")]:
            values = [(NOW-i*DAY-3600*j, tail[3-i] if i<=3 else 100)
                      for i in range(1,10) for j in range(5)]
            ref = history.reference(values,NOW,self.p,zone,True)
            self.assertEqual(ref["trend"]["type"],mode)
            self.assertTrue(ref["trend"]["adverse"])
            self.assertEqual(diagnosis.relative("download",74,"Mbps",ref,self.p,lower=True)["state"],"bad")

    def test_actual_history_window_profile_server_and_partial_filter(self):
        for i in range(1, 35):
            t=NOW-i*3600
            self.store(t,s=speed(t),analyze=False)
            self.store(t,s=speed(t,down=2,identity={**IDENTITY,"id":"new"}),analyze=False)
            self.store(t,s=speed(t,down=1,alternate=True),analyze=False)
            self.store(t,s={**speed(t,down=3),"status":"timeout"},analyze=False)
        b=history.baseline(self.db,NOW,IDENTITY,self.p)
        self.assertEqual(b[self.p["primary"]]["download"]["median"],80)
        self.assertEqual(b[self.p["secondary"]]["download"]["median"],1)
        self.assertEqual(b[self.p["primary"]]["download"]["n"],34)
        self.assertFalse(history.baseline(self.db,NOW,{"id":"another"},self.p)["tcp_ms"]["ready"])

    def test_hysteresis_thresholds_and_speed_recovery(self):
        for down,state,level in ((80,"clear","warning"),(47,"bad","warning"),(23,"bad","critical"),
                                 (50,"hold","warning"),(57,"clear","warning")):
            check = next(c for c in diagnosis.speed_checks(speed(down=down),self.ref,self.p) if c["kind"]=="download")
            self.assertEqual((check["state"],check["severity"]),(state,level))
        self.store(NOW,minute())
        for i,value in enumerate((46,45,51,60,65)):
            t=NOW+3600*i
            self.store(t,minute(),detail(),speed(t,down=value))
            self.assertEqual(bool(self.db.active_alerts()),i in (1,2,3))
        self.assertEqual(self.db.query("SELECT status FROM alerts WHERE alert_key=?",(incidents.KEY,))[0]["status"],"recovered")

    def test_incomplete_or_interfered_is_not_slow_or_recovery(self):
        for status in ("timeout","http_503","server_dns","busy"):
            observed = {**speed(down=1),"status":status}
            self.assertFalse(any(c["kind"]=="download" for c in diagnosis.speed_checks(observed,self.ref,self.p)))
        observed=speed(down=2)
        observed["download"]["quality"]="short"
        self.assertFalse(history.usable(observed,"download"))
        self.assertFalse(diagnosis.speed_checks({**speed(),"interference":"traffic"}, self.ref,self.p))
        self.assertFalse(diagnosis.speed_checks(speed(alternate=True),self.ref,self.p))

    def test_learning_no_speed_or_latency_alarm(self):
        for ref in (self.ref["tcp_ms"],self.ref[self.p["primary"]]["download"]):
            ref["ready"]=False
        for i in range(7):
            self.store(NOW+60*i,minute(ms=300),detail(),speed(down=1))
        self.assertFalse(self.db.active_alerts())
        self.assertNotIn("notice",self.state())

    def test_intermittent_and_gateway_up_internet_down(self):
        timeline = [(NOW+i*60,c) for i,c in enumerate([3,0,3,0,3,0,3])]
        checks=diagnosis.short_checks(minute(), self.ref, self.p,timeline)
        self.assertIn("intermittent",{c["kind"] for c in checks if c["state"]=="bad"})
        for i in range(5):
            self.store(NOW+i*60,minute(0))
        episode=self.state()["episode"]
        self.assertEqual(episode["evidence"]["kind"],"outage")
        self.assertEqual(episode["severity"],"critical")
        self.assertEqual(episode["gateway"]["received"],6)
        self.assertIn("non separabili",episode["cause"])
        self.assertNotIn("notice",self.state())

    def test_loss_on_two_peers_dns_and_jitter(self):
        for received, bad in ((30, False), (29, False), (28, True), (20, True)):
            checks = diagnosis.detail_checks(detail(received), self.ref, self.p)
            check = next(c for c in checks if c["kind"] == "loss")
            self.assertEqual(check["state"] == "bad", bad)
        one = detail()
        one["targets"]["quad9"] = train(0)
        one.update(probes.loss_summary(one["targets"], 24))
        self.assertEqual(next(c for c in diagnosis.detail_checks(one, self.ref, self.p)
                              if c["kind"] == "loss")["state"], "clear")
        for d in (detail(0), {**detail(15), "sufficient": False}):
            self.assertNotIn("loss", {c["kind"] for c in diagnosis.detail_checks(d, self.ref, self.p)})
        d = {**detail(), "dns": [{"ok": False}] * 2, "dns_ms": None, "jitter_ms": 40}
        self.assertEqual({c["kind"] for c in diagnosis.detail_checks(d, self.ref, self.p)
                          if c["state"] == "bad"}, {"jitter", "dns_failure"})
        d.update(tcp_ms=None)
        self.assertFalse(any(c["kind"] == "dns_failure" for c in diagnosis.detail_checks(d, self.ref, self.p)))

    def test_causes_distinguish_local_and_external(self):
        def cause(kinds, evidence, current=None, alt=None):
            return diagnosis.infer(set(kinds), minute(), evidence, current or {}, alt or {}, self.p)[0]
        self.assertIn("Wi-Fi", cause(["latency"], {**detail(), "gateway": train(22), "radio": {"signal_dbm": -75}}))
        self.assertIn("gateway", cause(["outage"], {**detail(), "gateway": train(23)}))
        self.assertIn("DNS", cause(["dns_failure"], detail()))
        self.assertIn("CPU", cause(["latency"], {**detail(), "overloaded": True}))
        rates = {"wlp0": {"upload_mbps": 7}}
        self.assertIn("saturazione", cause(["loss"], {**detail(), "rates": rates}))
        self.assertIn("ExpressVPN", cause(["loss"], detail()))
        self.assertIn("primario", cause(["server"], detail(), alt=speed(alternate=True)))
        self.assertIn("primario", cause(["download"], detail(), speed(down=20), speed(alternate=True)))
        direct = minute(identity={**IDENTITY, "tunnel": False, "expressvpn": "disconnected"})
        self.assertIn("congestione", diagnosis.infer({"loss"}, direct, detail(), {}, {}, self.p)[0])

    def test_confirmation_expiry_no_single_outlier(self):
        for i in (0, 60, 180, 240):
            self.store(NOW+i, minute(ms=210))
        self.assertFalse(self.db.active_alerts())
        m = minute(2, ms=505)
        m["targets"]["cloudflare"]["tcp_ms"] = 10
        m["targets"]["google"]["tcp_ms"] = 1000
        self.store(NOW+300, m)
        self.assertFalse(self.db.active_alerts())
        for i in (360, 420, 480):
            self.store(NOW+i, minute(ms=210))
        self.assertEqual(self.state()["episode"]["evidence"]["kind"], "latency")

    def test_network_switch_closes_but_does_not_invent_recovery(self):
        for i in range(6):
            self.store(NOW+i*60, minute(ms=210))
        new = {**IDENTITY, "id": "changed", "tunnel": False}
        self.store(NOW+360, minute(identity=new))
        self.assertEqual(self.state()["path"], "changed")
        self.assertNotIn("episode", self.state())
        self.assertNotIn("notice", self.state())
        self.assertEqual(self.db.get_state("diagnostic", None, namespace=NAMESPACE), {})
        row = self.db.query("SELECT details_json FROM alerts")[0]
        self.assertTrue(json.loads(row["details_json"])["path_changed"])

    def test_no_learning_telegram_for_absolute_outage(self):
        self.ref["tcp_ms"]["ready"] = False
        for i in range(10):
            self.store(NOW+i*60, minute(0))
        self.assertIn("episode", self.state())
        self.assertNotIn("notice", self.state())
        self.assertFalse(delivery.health(self.state(), self.p, NOW+540)[0])

    def test_episode_dedup_restart_recovery_and_cooldown(self):
        success = NotificationResult("telegram", NAMESPACE, True, True, "sent")
        with patch.object(delivery, "send_telegram_message", return_value=success) as send:
            for i in range(8):
                t = NOW + 60*i
                self.store(t, minute(ms=100))
                delivery.deliver_notice(self.db, self.cfg, t)
            self.assertEqual(send.call_count, 1)
            message = send.call_args.args[1]
            for part in ("100 ms", "20 ms", "+400.0%", "Durata", "confidenza", "Controlla"):
                self.assertIn(part, message)
            self.db.close()
            self.db = Database(self.cfg["monitor"]["database_path"])
            self.addCleanup(self.db.close)
            for i in range(8, 41):
                self.store(NOW+i*60, minute(ms=100))
                delivery.deliver_notice(self.db, self.cfg, NOW+i*60)
            self.assertEqual(send.call_count, 1)
            scheduled = self.db.get_state("diagnostic", {}, namespace=NAMESPACE)
            self.assertEqual(scheduled["id"], NOW+120)
            self.assertLessEqual(abs(scheduled["due"] - scheduled["id"] - 300), 30)
            self.store(NOW+41*60, minute(ms=20))
            self.assertTrue(self.db.active_alerts())
            self.store(NOW+42*60, minute(ms=20))
            delivery.deliver_notice(self.db, self.cfg, NOW+42*60)
            self.assertFalse(self.db.active_alerts())
            self.assertEqual(send.call_count, 2)
            self.assertIn("Rientro", send.call_args.args[1])
            for i in range(43, 52):
                self.store(NOW+i*60, minute(ms=100))
                delivery.deliver_notice(self.db, self.cfg, NOW+i*60)
            self.assertEqual(send.call_count, 2)
            rows = self.db.query("SELECT status, details_json FROM alerts ORDER BY id")
            self.assertEqual([r["status"] for r in rows], ["recovered", "active"])
            self.assertEqual(json.loads(rows[0]["details_json"])["duration_seconds"], 42*60)

    def test_failed_delivery_not_replayed_after_resolution(self):
        for i in range(6):
            self.store(NOW+i*60, minute(ms=110))
        failure = NotificationResult("telegram", NAMESPACE, True, False, "failed")
        with patch.object(delivery, "send_telegram_message", return_value=failure) as send:
            delivery.deliver_notice(self.db, self.cfg, NOW+300)
            delivery.deliver_notice(self.db, self.cfg, NOW+360)
            self.store(NOW+360, minute())
            self.store(NOW+420, minute())
            delivery.deliver_notice(self.db, self.cfg, NOW+700)
            self.assertEqual(send.call_count, 1)
        self.assertNotIn("notice", self.state())

    def test_logged_condition_not_reconfirmed_by_different_metric(self):
        self.store(NOW, minute())
        for i in range(2):
            at = NOW+i*3600
            self.store(at, minute(), detail(), speed(at, down=10))
        before = self.db.active_alerts()[0]
        for j in range(1, 7):
            self.store(NOW+3600+60*j, minute())
        after = self.db.active_alerts()[0]
        self.assertEqual(after["occurrence_count"], before["occurrence_count"])
        self.assertEqual(after["last_seen_utc"], before["last_seen_utc"])

    def test_kuma_collector_stale_vs_degradation(self):
        for i in range(6):
            self.store(NOW+60*i, minute(ms=110))
        state = self.state()
        active = delivery.health(state, self.p, NOW+300)
        self.assertFalse(active[0])
        self.assertIn("Degrado", active[1])
        for now, failed in ((NOW+360, True), (NOW+540, False)):
            healthy, msg = delivery.health(state, self.p, now, failed)
            self.assertFalse(healthy)
            self.assertIn("Collector", msg)
        self.assertIsNone(coordinator._category_alert_endpoint(NAMESPACE, "internet.quality", None, self.cfg))
        self.p["telegram"] = False
        with patch.object(delivery.time, "time", return_value=NOW+310), patch.object(
            delivery, "send_named_heartbeat", return_value=NotificationResult(
                "uptime-kuma", NAMESPACE, True, True, "delivered")) as heartbeat:
            delivery.publish(self.db, self.cfg, False)
            heartbeat.assert_called_once()
            self.assertEqual(heartbeat.call_args.args[1], "internet_quality")
            self.assertIn("iq-", heartbeat.call_args.kwargs["message"])
            self.assertFalse(heartbeat.call_args.kwargs["healthy"])

    def test_safety_gates_no_large_requests(self):
        for override, status in (({"metered": "yes"}, "metered_or_unknown"),
                                 ({"metered": "unknown"}, "metered_or_unknown"),
                                 ({"identified": False}, "unknown_path"),
                                 ({"link": "gsm"}, "unknown_path")):
            with patch.object(budget, "traffic") as traffic, patch.object(budget, "measure") as send:
                result = budget.scheduled(self.cfg, self.db, detail(identity={**IDENTITY, **override}), NOW)
                self.assertEqual(result["status"], status)
                traffic.assert_not_called()
                send.assert_not_called()
        for d, rate, status in (
            (detail(), None, "counters_unavailable"),
            (detail(), {"upload_mbps": 2.1}, "busy"),
            ({**detail(), "rates": {"wlp0": {"download_mbps": 6}}}, {}, "busy_interval"),
            ({**detail(), "overloaded": True}, {}, "host_busy"),
            ({**detail(0), "tcp_ms": None}, {}, "no_connectivity"),
        ):
            with patch.object(budget, "traffic", return_value=rate), patch.object(budget, "busy_sources",
                    return_value=[]), patch.object(budget, "measure") as send:
                self.assertEqual(budget.scheduled(self.cfg, self.db, d, NOW)["status"], status)
                send.assert_not_called()
        self.assertIsNone(self.db.get_state("budget:"+budget.month(NOW), None, namespace=NAMESPACE))

    def test_budget_month_reset_and_pacing(self):
        start = int(datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp())
        ledger = {"charged": 0}
        for hour in range(24*31):
            for diagnostic in (False, True):
                allowance = budget.plan(self.p, ledger, start+hour*3600+300*int(diagnostic), diagnostic)
                if allowance:
                    ledger["charged"] += budget.charge(allowance*MIB, None)
        self.assertLessEqual(ledger["charged"]+budget.probe_volume(self.p, 31*DAY), 72e9)
        self.assertEqual(budget.plan(self.p, ledger, start+31*DAY-1, False), 0)
        self.assertNotEqual(budget.month(start-1), budget.month(start))
        self.assertEqual(budget.plan({**self.p, "monthly_gb": 0.1}, {}, NOW, False), 0)
        self.assertEqual(budget.plan(self.p, {"charged": 72_000_000_000}, NOW, False), 0)
        self.assertGreater(budget.plan(self.p, {}, NOW, False), 24)

    def test_lock_and_killed_worker_never_double_spend(self):
        lock = Path(self.cfg["monitor"]["lock_path"] + ".internet")
        with exclusive_lock(lock, timeout=0), patch.object(budget, "measure") as measure:
            self.assertIsNone(budget.scheduled(self.cfg, self.db, detail(), NOW))
            measure.assert_not_called()
        with patch.object(budget, "traffic", return_value={}), patch.object(
                budget, "counters", return_value=(10, 11)), patch.object(
                budget, "measure", side_effect=TimeoutError) as send:
            with self.assertRaises(TimeoutError):
                budget.scheduled(self.cfg, self.db, detail(), NOW)
            with Database(self.db.path) as restarted:
                self.assertIsNone(budget.scheduled(self.cfg, restarted, detail(), NOW+310))
                ledger = restarted.get_state("budget:"+budget.month(NOW), {}, namespace=NAMESPACE)
                self.assertGreater(ledger["unsettled"], 8*MIB)
                self.assertEqual(ledger["charged"], ledger["unsettled"])
            self.assertEqual(send.call_count, 1)

    def test_timeout_partial_payload_and_independent_retry(self):
        key = "budget:"+budget.month(NOW)
        timeout = {"status": "timeout", "download_bytes": 4*MIB, "upload_bytes": 165}
        with patch.object(budget, "traffic", return_value={}), patch.object(
                budget, "counters", side_effect=[(0, 0), (5*MIB, 200), (0, 0), (5*MIB, 200)]), patch.object(
                budget, "measure", return_value=timeout) as send:
            measured = budget.scheduled(self.cfg, self.db, detail(), NOW)
            self.assertEqual(measured["payload"], 4*MIB+165)
            self.assertEqual(measured["charged"], 5*MIB+200)
            self.assertIsNone(budget.scheduled(self.cfg, self.db, detail(), NOW+300))
            self.db.set_state("diagnostic", {"id": 8, "kind": "server", "path": "test",
                                            "due": NOW+300, "until": NOW+1500}, namespace=NAMESPACE)
            self.assertIsNone(budget.scheduled(self.cfg, self.db, detail(), NOW+260))
            alt = budget.scheduled(self.cfg, self.db, detail(), NOW+300)
            self.assertEqual(alt["server"], self.p["secondary"])
            self.assertLessEqual(alt["limit_mib"], 24)
            self.assertIsNone(budget.scheduled(self.cfg, self.db, detail(), NOW+600))
            self.assertEqual(send.call_count, 2)
        ledger = self.db.get_state(key, {}, namespace=NAMESPACE)
        self.assertEqual(ledger["attempts"], 2)
        self.assertEqual(ledger["unsettled"], 0)

    def test_speed_transfer_never_switches_network(self):
        with patch.object(transfer, "server_address", return_value="192.0.2.1"), patch.object(
                transfer, "route", return_value="eth0"), patch.object(transfer, "Connection") as conn:
            measured = transfer.measure(self.cfg, IDENTITY, self.p["primary"], 16)
            self.assertEqual(measured["status"], "different_route")
            conn.assert_not_called()

    def test_report_rollup_retention_backup_and_cli(self):
        start = NOW//3600*3600 - 7200
        for i in range(61):
            self.store(start+60*i, m=minute(0 if i in (59, 60) else 3),
                       d=detail() if i%5 == 0 else None, analyze=False)
        self.store(start, s=speed(start), analyze=False)
        self.store(NOW, minute(), detail())
        history.rollup(self.db, NOW+90)
        history.rollup(self.db, NOW+90)
        events = self.db.query("SELECT count(*) n FROM periodic_metrics WHERE name=?", (collect.HOUR,))
        self.assertEqual(events[0]["n"], 2)
        for period in report.PERIODS:
            result = report.report(self.db.path, self.cfg, period, now=NOW+5)
            self.assertEqual(result["availability"]["outages"], 1)
            self.assertEqual(result["availability"]["samples"], 62)
            self.assertEqual(result["traffic"]["period_payload_bytes"], 12*MIB)
            self.assertEqual(result["latest_valid"]["download"]["mbps"], 80)
            self.assertIn("bitrate radio", report.text(result))
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["--database", str(self.db.path), "internet", "--period", "90d", "--json"]), 0)
        self.assertEqual(json.loads(output.getvalue())["period"], "90d")
        self.assertTrue(self.db.backup(Path(self.temp.name)/"copy.db").is_file())
        stats = self.db.apply_retention(now=collect.utc(NOW+16*DAY))
        self.assertGreater(stats["metrics_deleted"], 0)
        self.assertTrue(self.db.query("SELECT 1 FROM metric_aggregates WHERE name=?", (collect.MINUTE,)))
        self.assertTrue(self.db.query("SELECT 1 FROM periodic_metrics WHERE name=?", (collect.HOUR,)))
        self.assertEqual(self.db.integrity_check(), ["ok"])
        self.assertFalse(self.db.query("PRAGMA foreign_key_check"))

    def test_fast_timer_uses_one_quality_channel_with_slow_lock(self):
        result = NotificationResult("uptime-kuma", "fixture", True, True, "delivered")
        with ExitStack() as stack:
            for name, response in (
                ("send_category_heartbeat", result), ("send_named_heartbeat", result),
                ("send_service_heartbeats", []), ("send_event_job_heartbeats", []),
                ("_endpoint_alert_snapshot", ({}, [])), ("prompt_history_freshness", (True, "ok")),
                ("_discord_exporter_service_health", (True, "ok")),
                ("_run_isolated_scope", {"scope": "minute", "outcome": "ok", "duration_ms": 40}),
            ):
                stack.enter_context(patch.object(coordinator, name, return_value=response))
            heartbeat = stack.enter_context(patch.object(delivery, "send_named_heartbeat", return_value=result))
            stack.enter_context(exclusive_lock(self.cfg["monitor"]["lock_path"] + ".slow"))
            self.store(NOW, minute())
            stack.enter_context(patch.object(delivery.time, "time", return_value=NOW+2))
            r = coordinator._collect_command(Namespace(scope="fast", json=True), self.cfg, self.db)
            self.assertEqual([x["outcome"] for x in r["results"]], ["ok", "deferred", "deferred"])
            heartbeat.assert_called_once()
            self.assertTrue(heartbeat.call_args.kwargs["healthy"])
            self.p["enabled"] = False
            coordinator._collect_command(Namespace(scope="fast", json=True), self.cfg, self.db)
            heartbeat.assert_called_once()

    def test_unlimited_wifi_and_explicit_metered_profile(self):
        for label, expected in (("no (guessed)", "no"), ("yes (guessed)", "yes"),
                                ("yes", "yes"), ("unknown", "unknown")):
            fixture = ("GENERAL.DEVICE:wlp0\nGENERAL.TYPE:wifi\nGENERAL.STATE:100 (connected)\n"
                       f"GENERAL.CON-UUID:synthetic-profile\nGENERAL.METERED:{label}\n"
                       "IP4.GATEWAY:192.0.2.1\n")
            replies = [CommandResult((), 0, v, "", 1) for v in
                       (fixture, '[{"dev":"tun0"},{"dev":"wlp0","metric":600}]', "connected:full")]
            with patch.object(periodic, "external", side_effect=replies):
                snapshot, error = periodic._network_manager_snapshot(self.cfg)
            self.assertIsNone(error)
            self.assertEqual(snapshot["metered"], expected)
            with patch.object(probes, "route", return_value="tun0"), patch.object(
                    probes, "_express", return_value=("connected", "region1")):
                a = probes.path(self.cfg, snapshot)
                self.assertTrue(a["tunnel"])
                self.assertNotIn("synthetic-profile", json.dumps(a))
                self.assertNotEqual(probes.path(self.cfg, {**snapshot, "profile": "next"})["id"], a["id"])
            with patch.object(probes, "route", return_value="tun0"), patch.object(
                    probes, "_express", return_value=("connected", "region2")):
                self.assertNotEqual(probes.path(self.cfg, snapshot)["id"], a["id"])

    def test_http_timeout_rate_limit_missing_and_partial(self):
        for status in ("http_429", "http_403"):
            with Database(":memory:") as db, patch.object(budget, "traffic", return_value={}), patch.object(
                    budget, "counters", return_value=(2, 1)), patch.object(budget, "measure", return_value={
                        "status": status, "download_bytes": 0, "upload_bytes": 0}) as send:
                self.assertEqual(budget.scheduled(self.cfg, db, detail(), NOW)["status"], status)
                self.assertEqual(budget.scheduled(self.cfg, db, detail(), NOW+3600)["status"], "backoff")
                send.assert_called_once()
        with patch.object(transfer, "server_address", return_value="192.0.2.1"), patch.object(
                transfer, "route", return_value="tun0"), patch.object(transfer, "tcp", return_value=(10, "ok")), \
                patch.object(transfer, "Connection") as factory:
            connection = factory.return_value
            connection.bytes = {"download": 24576, "upload": 0}
            connection.request_body.side_effect = TimeoutError
            result = transfer.measure(self.cfg, IDENTITY, self.p["primary"], 16)
            self.assertEqual((result["status"], result["download_bytes"]), ("timeout", 24576))
            self.assertNotIn("download", result)

    def test_download_size_redirect_and_response_encoding_guards(self):
        for status, encoding, chunk, reason in ((301, "identity", b"", "http_301"),
                                               (200, "gzip", b"", "encoded"),
                                               (200, "identity", b"tiny", "incomplete")):
            conn = transfer.Connection(self.p["primary"], "192.0.2.1", float("inf"))
            conn.sock = MagicMock()
            conn.sock.fileno.return_value = -1
            reply = MagicMock(status=status)
            reply.__enter__.return_value = reply
            reply.getheader.side_effect = lambda field, default: {
                "Content-Encoding": encoding, "Content-Type": "application/octet-stream"}[field]
            reply.read1.side_effect = [chunk, b""]
            with patch.object(conn, "getresponse", return_value=reply):
                with self.assertRaisesRegex(transfer.TestStopped, reason):
                    conn.request_body("download", MIB, b"")
            self.assertEqual(conn.bytes["download"], len(chunk))
            conn.close()

    def test_hourly_band_and_recurrence_require_distinct_days(self):
        samples = [speed(NOW-i*DAY+j*3600, down=80 if j < 2 else 35)
                   for i in range(3) for j in (0, 1, 4, 5)]
        self.assertFalse(report._bands(samples[:8], timezone.utc))
        self.assertEqual([r["median"] for r in report._bands(samples, timezone.utc)], [80, 35])
        for i in range(3):
            start = NOW-(3-i)*DAY
            for j in range(5):
                self.store(start+60*j, minute(ms=100))
            for j in (5, 6):
                self.store(start+60*j, minute())
        result = report.report(self.db.path, self.cfg, "7d", now=NOW)
        self.assertEqual(result["recurring"][0]["days"], 3)
        self.assertIn("Ricorrenza", report.text(result))
        self.assertIn("Latenza TCP", report.text(result, incidents_only=True))

    def test_empty_db_and_freshness_after_no_sample(self):
        self.assertIn("Nessun campione", report.text(report.report(self.db.path, self.cfg, now=NOW)))
        self.store(NOW, minute())
        self.assertFalse(collect._due(self.db, "minute", NOW+5, 60))
        self.assertTrue(collect._due(self.db, "minute", NOW+65, 60))
        state = self.state()
        state["minute_at"] = NOW+1000
        self.assertIn("dettagli", delivery.health(state, self.p, NOW+1001)[1])
        state.update(detail_at=NOW+8000, minute_at=NOW+8000)
        self.assertIn("velocità", delivery.health(state, self.p, NOW+8001)[1])
