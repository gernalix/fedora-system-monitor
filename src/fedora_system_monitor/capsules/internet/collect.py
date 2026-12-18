"""Records consumed by existing minute, five-minute and hourly retention tiers."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import time

from ..collectors.model import record
from . import budget, probes
from .settings import NAMESPACE

SOURCE = "fsm_internet"
MINUTE = "internet_connect_latency_ms"
DETAIL = "internet.loss_pct"
SPEED = "internet.download_mbps"
HOUR = "internet.hour"


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def metric(cadence, name, value, unit, details=None, **options):
    return record(cadence, "network", name, value, unit, source=SOURCE, details=details, **options)


def _due(db, key, now, step):
    state = db.get_state("decision", {}, namespace=NAMESPACE)
    previous = state.get(key, {}).get("at", state.get(key + "_at", 0))
    return int(now // step) != int(previous // step)


def essential(result, config, db, snapshot):
    policy = config["internet_quality"]
    now = time.time()
    if not _due(db, "minute", now, policy["minute_seconds"]):
        return
    sample = probes.minute(config, snapshot)
    sample["at"] = int(now)
    ok = sample["reachable"] > 0
    result.metrics.extend([
        metric(60, "network.internet_reachable", int(ok), "boolean",
               {"responding": sample["reachable"]}, outcome="ok" if ok else "error",
               error_message=None if ok else "no responding Internet destination"),
        {**metric(60, MINUTE, sample["tcp_ms"], "ms", sample), "timestamp_utc": utc(now)},
    ])
    gw = sample["gateway"]
    if gw:
        result.metrics.append(metric(60, "network.gateway_reachable", int(gw["received"] > 0), "boolean",
                                     {"wifi_connected": bool(snapshot.get("connected"))},
                                     device_id="default_gateway"))
        if gw["ms"] is not None:
            result.metrics.append(metric(60, "gateway_latency_ms", gw["ms"], "ms", device_id="default_gateway"))


def _load(db, now):
    load = {}
    for category, name in (("cpu", "cpu_total_used_percent"), ("memory", "memory.pressure_level")):
        rows = db.query("SELECT value FROM periodic_metrics WHERE category=? AND name=? AND timestamp_utc>=? "
                        "ORDER BY timestamp_utc DESC LIMIT 1", (category, name, utc(now - 150)))
        if rows and rows[0]["value"] is not None:
            load[name] = rows[0]["value"]
    return load


def extended(result, config, db, snapshot):
    policy = config["internet_quality"]
    now = time.time()
    request = db.get_state("diagnostic", {}, namespace=NAMESPACE)
    diagnostic = (request and request["due"] <= now < request["until"]
                  and request["id"] != db.get_state("budget:" + budget.month(now), {},
                                                     namespace=NAMESPACE).get("last_diagnostic"))
    if not _due(db, "detail", now, policy["detail_seconds"]) and not diagnostic:
        return
    rates = {}
    for item in result.metrics:
        for direction in ("download", "upload"):
            if item["name"] == f"interface_{direction}_bytes_per_second":
                rates.setdefault(item["device_id"], {})[direction + "_mbps"] = round(item["value"] * 8 / 1e6, 4)
    recent = db.query(
        "SELECT details_json FROM periodic_metrics WHERE category='network' AND name=? AND source=? "
        "AND timestamp_utc>=? ORDER BY timestamp_utc DESC LIMIT ?",
        (MINUTE, SOURCE, utc(now - policy["detail_seconds"] - 30),
         (policy["detail_seconds"] + policy["minute_seconds"] - 1) // policy["minute_seconds"]))
    detail = probes.detail(config, snapshot, rates, [json.loads(row["details_json"]) for row in recent])
    detail["at"] = int(now)
    load = detail["host"] = _load(db, now)
    detail["overloaded"] = load.get("cpu_total_used_percent", 0) >= 92 or load.get("memory.pressure_level", 0) >= 1
    interface = detail["path"]["interface"]
    if budget.busy(policy, rates.get(interface, {})):
        detail["sources"] = budget.busy_sources(config)
    result.metrics.extend([
        {**metric(300, DETAIL, detail["loss_pct"], "%", detail), "timestamp_utc": utc(now)},
        metric(300, "internet.jitter_ms", detail["jitter_ms"], "ms"),
        metric(300, "internet.dns_ms", detail["dns_ms"], "ms"),
    ])
    for key, name, unit in (("signal_dbm", "wifi_signal_dbm", "dBm"), ("tx_mbps", "wifi_bitrate_mbps", "Mbit/s"),
                            ("rx_mbps", "wifi_rx_bitrate_mbps", "Mbit/s")):
        if key in detail["radio"]:
            result.metrics.append(metric(300, name, detail["radio"][key], unit, {"basis": "iw_link"},
                                         device_id=snapshot.get("device")))
    speed = budget.scheduled(config, db, detail, now)
    if speed:
        outcome = "ok" if speed["status"] == "ok" else "skipped" if "payload" not in speed else "error"
        for key, name in (("download", SPEED), ("upload", "internet.upload_mbps")):
            item = metric(3600, name, speed.get(key, {}).get("mbps"), "Mbit/s",
                          speed if key == "download" else {"status": speed["status"], "server": speed["server"]},
                          device_id=speed["server"], outcome=outcome)
            item["timestamp_utc"] = utc(now)
            result.metrics.append(item)
