"""Small, indexed time windows on existing v8 metrics and hourly rollups."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
import json
import math
from statistics import median

from .collect import DETAIL, HOUR, MINUTE, SOURCE, SPEED, metric, utc
from .probes import midpoint
from .settings import DAY, NAMESPACE


def read(query, name, start, end):
    rows = query("SELECT timestamp_utc, details_json FROM periodic_metrics INDEXED BY idx_metrics_name_time "
                 "WHERE category='network' AND name=? AND timestamp_utc>=? AND timestamp_utc<? "
                 "AND source=? ORDER BY timestamp_utc,id", (name, utc(start), utc(end), SOURCE))
    for row in rows:
        item = json.loads(row["details_json"])
        if "at" not in item:
            item["at"] = int(datetime.fromisoformat(row["timestamp_utc"]).timestamp())
        yield item


def summarize(minutes, details):
    counts = {"samples": len(minutes), "online": 0, "observed_s": 0,
              "offline_s": 0, "outages": 0, "sent": 0, "received": 0, "probe_estimate_bytes": 0}
    last = None
    for sample in minutes:
        step = sample.get("interval", 60)
        counts["observed_s"] += step
        counts["online"] += int(bool(sample["reachable"]))
        if not sample["reachable"]:
            counts["offline_s"] += step
            if (not last or last["reachable"] or sample["at"] - last["at"] > step * 1.6):
                counts["outages"] += 1
        counts["probe_estimate_bytes"] += sample["probe_estimate_bytes"]
        for target in sample["targets"].values():
            if train := target.get("icmp"):
                counts["sent"] += train["sent"]
                counts["received"] += train["received"]
        last = sample
    counts["probe_estimate_bytes"] += sum(d["probe_estimate_bytes"] for d in details)
    if minutes:
        counts.update(first=minutes[0]["at"], last=last["at"], step=last.get("interval", 60),
                      starts_down=not minutes[0]["reachable"], ends_down=not last["reachable"])
    counts.update(
        tcp_ms=midpoint(m["tcp_ms"] for m in minutes
                        if sum(t.get("tcp_ms") is not None for t in m["targets"].values()) >= 2),
        gateway_ms=midpoint((m["gateway"] or {}).get("ms") for m in minutes),
        dns_ms=midpoint(d["dns_ms"] for d in details),
        jitter_ms=midpoint(d["jitter_ms"] for d in details if d.get("sufficient")),
        loss_pct=round(100 * (1 - counts["received"] / counts["sent"]), 3)
        if counts["sent"] >= 40 else None,
    )
    return counts


def buckets(query, start, end):
    """UTC buckets partitioned by underlay, routing and observed VPN identity."""
    minutes, details = defaultdict(list), defaultdict(list)
    for name, group in ((MINUTE, minutes), (DETAIL, details)):
        for row in read(query, name, start, end):
            group[(row["at"] // 3600 * 3600, row["path"]["id"])].append(row)
    for bucket, key in sorted(minutes.keys() | details.keys()):
        series = minutes[bucket, key]
        extra = details[bucket, key]
        yield {"at": bucket, "path": (series or extra)[0]["path"],
               **summarize(series, extra)}


def rollup(db, now):
    # A minute of grace lets the previous five-minute worker commit its rows.
    end = int((now - 60) // 3600) * 3600
    start = db.get_state("rollup", None, namespace=NAMESPACE)
    if start is None:
        # Bootstrap after a missing checkpoint. Read just the first matching row,
        # then keep the same six-hour cap as a normal catch-up.
        first = db.query("SELECT timestamp_utc FROM periodic_metrics INDEXED BY idx_metrics_name_time "
                         "WHERE category='network' AND name=? AND source=? AND timestamp_utc>=? "
                         "ORDER BY timestamp_utc LIMIT 1", (MINUTE, SOURCE, utc(end - 14 * DAY)))
        start = (int(datetime.fromisoformat(first[0]["timestamp_utc"]).timestamp() // 3600) * 3600
                 if first else end)
        if start >= end:
            db.set_state("rollup", end, namespace=NAMESPACE)
    if start >= end:
        return
    start = max(start, end - 14 * DAY)
    stop = min(end, start + 6 * 3600)
    existing = {(r["at"], r["path"]["id"]) for r in read(db.query, HOUR, start, stop)}
    rows = []
    for item in buckets(db.query, start, stop):
        key = item["path"]["id"]
        if (item["at"], key) in existing:
            continue
        value = round(100 * item["online"] / item["samples"], 3) if item["samples"] else None
        row = metric(3600, HOUR, value, "%", item, device_id=key)
        row["timestamp_utc"] = utc(item["at"])
        rows.append(row)
    if rows:
        db.insert_metrics(rows)
    db.set_state("rollup", stop, namespace=NAMESPACE)


def percentile(values, p):
    ordered = sorted(values)
    position = (len(ordered) - 1) * p
    a = int(position)
    return round(ordered[a] + (ordered[math.ceil(position)] - ordered[a]) * (position - a), 3)


def distribution(values):
    if not values:
        return {"n": 0}
    centre = median(values)
    return {"n": len(values), "median": round(centre, 3),
            "mad": round(median(abs(v - centre) for v in values), 3),
            "p10": percentile(values, .1), "p90": percentile(values, .9),
            "p95": percentile(values, .95)}


def _drift(points, now, zone, lower):
    """Compare complete days, preserving the early reference against slow drift."""
    today = datetime.fromtimestamp(now, zone).date()
    days = defaultdict(list)
    for at, value in points:
        age = (today - datetime.fromtimestamp(at, zone).date()).days
        if age > 0:
            days[age].append(value)
    daily = {age: median(v) for age, v in days.items() if len(v) >= 4}
    if not all(i in daily for i in range(1, 4)) or len(daily) < 6:
        return {}
    prior = [v for i, v in daily.items() if i > 3]
    centre = median(prior)
    if centre <= 0:
        return {}
    tail = [daily[i] for i in (3, 2, 1)]
    delta = (median(tail) / centre - 1) * 100
    direction = -1 if lower else 1
    noise = median(abs(v - centre) for v in prior)
    if (abs(delta) < 20 or abs(median(tail) - centre) < 3 * noise
            or any((v - centre) * delta <= 0 or abs(v - centre) < .1 * centre for v in tail)):
        return {}
    progressive = all(direction * (b - a) > 0 for a, b in zip(tail, tail[1:]))
    return {"type": "progressive" if progressive else "shift", "delta_pct": round(delta, 2),
            "reference": round(centre, 3), "adverse": direction * delta > 0}


def reference(points, now, policy, zone, lower=False):
    """Only historical numeric observations. Selection precedes outlier filtering."""
    minimum = policy["min_samples"]
    first = now - policy["baseline_days"] * DAY
    valid = [(at, v) for at, v in points if first <= at < now and v is not None
             and math.isfinite(v) and v >= 0]
    local = datetime.fromtimestamp(now, zone)
    band, weekday = [], []
    for at, value in valid:
        when = datetime.fromtimestamp(at, zone)
        if when.hour // 4 == local.hour // 4:
            band.append((at, value))
            if when.weekday() == local.weekday():
                weekday.append((at, value))

    def sufficient(group, minimum_days):
        return len(group) >= minimum and len({datetime.fromtimestamp(t, zone).date()
                                              for t, _ in group}) >= minimum_days

    selected, mode = valid, "all"
    if sufficient(weekday, 4):
        selected, mode = weekday, "weekday_4h"
    elif sufficient(band, 4):
        selected, mode = band, "4h"
    values = [v for _, v in selected]
    summary = distribution(values)
    ready = sufficient(selected, 2) and max(t for t, _ in selected) - min(t for t, _ in selected) >= 18 * 3600
    if ready and summary["mad"] > 0:
        # Keep raw data and disclose excluded extremes. Never trim away a shift.
        filtered = [v for v in values if abs(v - summary["median"]) <= 8 * 1.4826 * summary["mad"]]
        if len(filtered) >= max(minimum, .9 * len(values)):
            summary = distribution(filtered)
    return {**summary, "ready": ready, "mode": mode, "excluded": len(values) - summary["n"],
            "trend": _drift(valid, now, zone, lower)}


def usable(speed, direction):
    return (speed.get("status") == "ok" and not speed.get("interference") and
            speed.get(direction, {}).get("quality") == "valid")


def baseline(db, now, identity, policy):
    key = identity["id"]
    hour = int(now // 3600)
    previous = db.get_state("baseline", {}, namespace=NAMESPACE)
    options = [policy[k] for k in ("baseline_days", "min_samples", "primary", "secondary")]
    if (previous.get("hour"), previous.get("path"), previous.get("options")) == (hour, key, options):
        return previous
    start = now - policy["baseline_days"] * DAY
    hours = [row for row in read(db.query, HOUR, start, hour * 3600)
             if row["path"]["id"] == key and row["samples"] >= 3]
    speeds = [row for row in read(db.query, SPEED, start, hour * 3600) if row["path"]["id"] == key]
    output = {"hour": hour, "path": key, "options": options}
    for metric_name in ("tcp_ms", "gateway_ms", "loss_pct", "dns_ms", "jitter_ms"):
        output[metric_name] = reference([(r["at"], r[metric_name]) for r in hours], now, policy, db.timezone)
    for server in (policy["primary"], policy["secondary"]):
        output[server] = {
            direction: reference([(s["at"], s[direction]["mbps"]) for s in speeds
                                  if s["server"] == server and usable(s, direction)],
                                 now, policy, db.timezone, lower=True)
            for direction in ("download", "upload")
        }
    db.set_state("baseline", output, namespace=NAMESPACE)
    return output
