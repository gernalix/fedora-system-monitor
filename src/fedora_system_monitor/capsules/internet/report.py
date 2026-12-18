"""Read-only local consultation. Report coverage as well as availability."""
from __future__ import annotations

import calendar
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import time
from zoneinfo import ZoneInfo

from ..reporting import _connection
from . import history
from .budget import month, probe_volume
from .collect import HOUR, SPEED, utc
from .delivery import health
from .incidents import KEY, LABELS
from .probes import midpoint
from .settings import DAY, NAMESPACE


PERIODS = {"24h": 1, "7d": 7, "30d": 30, "90d": 90}


def add_parser(subparsers):
    parser = subparsers.add_parser("internet", help="qualità della connessione e consumo dei test")
    parser.add_argument("--period", choices=PERIODS, default="24h")
    parser.add_argument("--incidents", action="store_true", help="mostra lo storico degli incidenti")
    parser.add_argument("--limit", type=int, default=20, choices=range(1, 101), metavar="1..100")


def _state(connection, key, default=None):
    row = connection.execute("SELECT state_json FROM dedup_state WHERE namespace=? AND state_key=?",
                             (NAMESPACE, key)).fetchone()
    return json.loads(row[0]) if row else default


def current(connection):
    state = _state(connection, "decision", {})
    if not state:
        return {}
    minute, detail = state.get("minute", {}), state.get("detail", {})
    return {"at": utc(state["minute_at"]) if state.get("minute_at") else None,
            "detail_at": utc(state["detail_at"]) if state.get("detail_at") else None,
            "path": minute.get("path"), "responding": minute.get("reachable"),
            "targets": minute.get("targets"), "gateway": minute.get("gateway"),
            "tcp_ms": minute.get("tcp_ms"), "loss_pct": detail.get("loss_pct"),
            "sufficient": detail.get("sufficient"), "sent": detail.get("sent"),
            "received": detail.get("received"), "jitter_ms": detail.get("jitter_ms"),
            "dns_ms": detail.get("dns_ms"), "dns": detail.get("dns"),
            "radio": detail.get("radio"), "traffic": detail.get("rates", {}),
            "connections": detail.get("targets"), "last_attempt": state.get("attempt"),
            "host": detail.get("host"), "busy_sources": detail.get("sources", []),
            "latest_primary": state.get("speed"),
            "alternate": state.get("alternate"), "learned": state.get("learned", False),
            "incident": state.get("episode"), "pending": list(state.get("conditions", {}))}


def _availability(hours):
    count = sum(h["samples"] for h in hours)
    online = sum(h["online"] for h in hours)
    sent = sum(h["sent"] for h in hours)
    received = sum(h["received"] for h in hours)
    interruptions = 0
    last = None
    for hour in sorted((h for h in hours if h["samples"]), key=lambda h: h["first"]):
        interruptions += hour["outages"]
        if (last and last["ends_down"] and hour["starts_down"] and
                0 < hour["first"] - last["last"] < 1.6 * hour["step"]):
            interruptions -= 1
        last = hour
    covered = sum(h["observed_s"] for h in hours)
    offline = sum(h["offline_s"] for h in hours)
    return {"samples": count, "online": online, "observed_seconds": covered,
            "offline_seconds_estimate": offline, "outages": interruptions,
            "availability_pct": round(100 * (1 - offline / covered), 3) if covered else None,
            "tcp_hourly_median_ms": midpoint(h["tcp_ms"] for h in hours),
            "jitter_hourly_median_ms": midpoint(h["jitter_ms"] for h in hours),
            "dns_hourly_median_ms": midpoint(h["dns_ms"] for h in hours),
            "sent": sent, "received": received,
            "loss_pct": round(100 * (1 - received / sent), 3) if sent else None}


def _bands(speeds, zone, direction="download"):
    groups = defaultdict(list)
    for speed in speeds:
        if history.usable(speed, direction):
            at = datetime.fromtimestamp(speed["at"], zone)
            groups[at.hour // 4].append((at.date(), speed[direction]["mbps"]))
    results = []
    for band, items in groups.items():
        days = len({d for d, _ in items})
        if len(items) >= 6 and days >= 3:
            results.append({"hours": f"{band*4:02d}–{(band+1)*4:02d}", "days": days,
                            **history.distribution([v for _, v in items])})
    return sorted(results, key=lambda x: -x["median"])


def _recurring(connection, start, zone):
    # Independent episode starts, grouped by the same path and local time.
    rows = connection.execute(
        "SELECT first_seen_utc,json_extract(details_json,'$.path.id'),"
        "json_extract(details_json,'$.initial.kind') FROM alerts WHERE alert_key=? AND first_seen_utc>=?",
        (KEY, utc(start)))
    groups = defaultdict(list)
    for first, path, kind in rows:
        local = datetime.fromisoformat(first).astimezone(zone)
        groups[path, kind, local.hour // 4].append(local.date())
    return [{"path": path, "kind": kind, "hours": f"{band*4:02d}–{(band+1)*4:02d}",
             "days": len(set(dates)), "episodes": len(dates)}
            for (path, kind, band), dates in groups.items() if len(set(dates)) >= 3]


def _cost(speeds, hours, policy, now, ledger, monthly):
    instant = datetime.fromtimestamp(now, timezone.utc)
    days = calendar.monthrange(instant.year, instant.month)[1]
    normal = [s for s in monthly if "payload" in s and not s["diagnostic"] and s["status"] == "ok"]
    multiplier = DAY * days / policy["speed_seconds"]
    seen = sum(s.get("payload", 0) for s in speeds)
    probes = sum(h["probe_estimate_bytes"] for h in hours)
    average = sum(s["payload"] for s in normal) / len(normal) if normal else None
    avg_charge = sum(s["charged"] for s in normal) / len(normal) if normal else None
    probe_month = probe_volume(policy, DAY * days)
    return {"period_payload_bytes": seen, "period_probe_estimate_bytes": probes,
            "period_charged_bytes": sum(s.get("charged", 0) for s in speeds),
            "period_underlay_bytes": sum(s.get("underlay") or 0 for s in speeds),
            "utc_month": month(now), "ledger": ledger, "monthly_budget_gb": policy["monthly_gb"],
            "projection_samples": len(normal), "monthly_probe_estimate_bytes": probe_month,
            "monthly_payload_bytes": round(average * multiplier) if normal else None,
            "monthly_estimate_bytes": round(avg_charge * multiplier + (probe_month or 0)) if normal else None,
            "projection_basis": "successful regular attempts at full cadence; extra diagnostics excluded"}


def _trend(speeds, hours, days, zone):
    output = []
    per_day, per_hour = defaultdict(list), defaultdict(list)
    for records, grouped in ((speeds, per_day), (hours, per_hour)):
        for row in records:
            grouped[datetime.fromtimestamp(row["at"], zone).date()].append(row)
    for day in sorted(per_day.keys() | per_hour.keys()):
        day_speeds, daily = per_day[day], per_hour[day]
        output.append({"day": day.isoformat(), **_availability(daily),
                       **{d: midpoint(r[d]["mbps"] for r in day_speeds if history.usable(r, d))
                          for d in ("download", "upload")}})
    return output[-(days+1):]


def report(path, config, period="24h", limit=20, now=None):
    now = int(time.time() if now is None else now)
    days = PERIODS[period]
    start = now - days * DAY
    zone = ZoneInfo(config["monitor"]["timezone"])
    policy = config["internet_quality"]
    with _connection(path) as connection:
        connection.execute("PRAGMA query_only=ON")
        state = _state(connection, "decision", {})
        snapshot = current(connection)
        baseline = _state(connection, "baseline", {})
        # Whole, sealed hours followed by a bounded raw tail. No double-counting.
        watermark = _state(connection, "rollup", now // 3600 * 3600)
        boundary = min(now, max(start, watermark))
        first = (start + 3599) // 3600 * 3600
        hours = list(history.read(connection.execute, HOUR, first, boundary))
        if first > start:
            hours.extend(history.buckets(connection.execute, start, min(boundary, first)))
        hours.extend(history.buckets(connection.execute, max(boundary, now - 7 * DAY), now + 1))
        first_of_month = datetime.fromtimestamp(now, timezone.utc).replace(day=1, hour=0, minute=0, second=0)
        month_start = int(first_of_month.timestamp())
        all_speeds = list(history.read(connection.execute, SPEED, min(start, month_start, now - policy["baseline_days"] * DAY), now+1))
        speeds = [s for s in all_speeds if s["at"] >= start]
        monthly = [s for s in all_speeds if s["at"] >= month_start]
        ledger = _state(connection, "budget:" + month(now), {})
        recurring = _recurring(connection, start, zone)
        incidents = []
        for row in connection.execute(
            "SELECT id,first_seen_utc,recovered_at_utc,status,severity,details_json FROM alerts "
            "WHERE alert_key=? AND (timestamp_utc>=? OR status='active') ORDER BY timestamp_utc DESC LIMIT ?",
            (KEY, utc(start), min(100, max(1, limit)))):
            item = dict(row)
            item["evidence"] = json.loads(item.pop("details_json"))
            incidents.append(item)
    profile = state.get("path")
    healthy, message = health(state, policy, now)
    matching = [s for s in all_speeds if s["path"]["id"] == profile and s["server"] == policy["primary"]
                and not s["diagnostic"]]
    relevant = [s for s in matching if s["at"] >= start]
    valid = [s for s in matching if all(history.usable(s, d) for d in ("download", "upload"))]
    latest = valid[-1] if valid else None
    if latest:
        latest = {**latest, "age_seconds": now - latest["at"],
                  "stale": now - latest["at"] > policy["speed_seconds"] * 2}
    bands = _bands(relevant, zone)
    return {"period": period, "enabled": policy["enabled"] and config["collection"]["internet_check_enabled"],
            "healthy": healthy if snapshot else None, "message": message if snapshot else "Nessun campione",
            "current": snapshot, "baseline": baseline, "minimum": policy["min_samples"],
            "policy": {k: v for k, v in policy.items() if k not in ("telegram", "kuma")},
            "primary": policy["primary"], "latest_valid": latest, "availability": _availability(hours),
            "observed_paths": len({h["path"]["id"] for h in hours}),
            "speed_distribution": {d: history.distribution([s[d]["mbps"] for s in relevant if history.usable(s, d)])
                                   for d in ("download", "upload")},
            "attempts": dict(Counter(s["status"] for s in speeds)),
            "bands": bands, "upload_bands": _bands(relevant, zone, "upload"),
            "recurring": recurring, "trend": _trend(relevant, hours, days, zone),
            "incidents": incidents, "traffic": _cost(speeds, hours, policy, now, ledger, monthly)}


def _n(value, decimals=2):
    return "n.d." if value is None else f"{value:.{decimals}f}"


def text(result, incidents_only=False):
    lines = []
    for incident in result["incidents"]:
        item = incident["evidence"]
        e = item["evidence"]
        end = incident["recovered_at_utc"] or "aperto"
        if item.get("path_changed"):
            end += " (cambio percorso, recupero non verificato)"
        lines.append(f"#{incident['id']}  {incident['first_seen_utc']} → {end} "
                     f"{incident['severity']} · {LABELS.get(e['kind'], e['kind'])} {_n(e['value'])} {e['unit']} "
                     f"(abituale {_n(e.get('usual'))}, variazione {_n(e.get('change_pct'), 1)}%) · "
                     f"{item['duration_seconds']/60:.1f} min · {item['cause']} ({item['confidence']}). {item['action']}")
    if incidents_only:
        return "\n".join(lines) or "Nessun incidente registrato nel periodo."
    c = result["current"]
    if not c:
        return "Nessun campione di qualità Internet disponibile."
    base = result["baseline"]
    path = c.get("path") or {}
    wifi = c.get("radio") or {}
    health_line = result["message"].split(" ", 1)[-1]
    via = ", ".join(dict.fromkeys(r or "n.d." for r in path.get("routes", ()))) or "n.d."
    out = [f"Internet · {result['period']} · {c['at'] or 'in attesa'} · {health_line}",
           f"Percorso {path.get('interface') or 'n.d.'} → {via}, ExpressVPN {path.get('expressvpn', 'n.d.')}, VPN router non verificata",
           f"Gateway {_n((c.get('gateway') or {}).get('ms'))} ms · DNS {_n(c['dns_ms'])} ms · "
           f"jitter {_n(c['jitter_ms'])} ms · perdita ICMP {_n(c['loss_pct'])}% ({c['received'] or 0}/{c['sent'] or 0})"
           + ("" if c["sufficient"] else " · campione incompleto"),
           f"Wi-Fi {_n(wifi.get('signal_dbm'),0)} dBm · bitrate radio RX/TX "
           f"{_n(wifi.get('rx_mbps'),1)}/{_n(wifi.get('tx_mbps'),1)} Mbps"]
    for iface, rates in c["traffic"].items():
        out.append(f"Traffico {iface} ↓{_n(rates.get('download_mbps'))} ↑{_n(rates.get('upload_mbps'))} Mbps")
    if not result["enabled"]:
        out.insert(0, "Raccolta qualità disattivata. Ultime osservazioni archiviate.")
    for name, target in (c["targets"] or {}).items():
        icmp = target.get("icmp") or {}
        out.append(f"{name} · TCP {_n(target.get('tcp_ms'))} ms · ICMP {_n(icmp.get('ms'))} ms")
    latest = result["latest_valid"]
    if latest:
        out.append(f"Capacità HTTPS {latest['server']} alle {utc(latest['at'])} "
                   f"↓{_n(latest['download']['mbps'])} ↑{_n(latest['upload']['mbps'])} Mbps"
                   + (" · misura datata" if latest["stale"] else ""))
        out.append(f"TCP a riposo {_n(latest.get('idle_ms'))} ms · sotto carico ↓{_n(latest['download']['loaded_ms'])} "
                   f"↑{_n(latest['upload']['loaded_ms'])} ms · {latest['seconds']} s · {latest['payload']/1e6:.2f} MB")
    attempt = c["last_attempt"]
    if attempt:
        out.append(f"Ultimo tentativo {utc(attempt['at'])} · {attempt['server']} · {attempt['status']}"
                   + (f" · {attempt['interference']}" if attempt.get("interference") else ""))
    if alt := c["alternate"]:
        out.append(f"Verifica {utc(alt['at'])} · {alt['server']} · {alt['status']} · "
                   f"↓{_n(alt.get('download', {}).get('mbps'))} ↑{_n(alt.get('upload', {}).get('mbps'))} Mbps")
    for direction, label in (("download", "Download"), ("upload", "Upload")):
        ref = base.get(result["primary"], {}).get(direction, {})
        typical = f"{ref['median']} Mbps" if ref.get("ready") else "in apprendimento"
        out.append(f"{label} abituale {typical} · {ref.get('n',0)} campioni (minimo {result['minimum']})")
    a, costs, bands = result["availability"], result["traffic"], result["bands"]
    out.append(f"Disponibilità osservata {_n(a['availability_pct'])}% · {a['online']}/{a['samples']} campioni "
               f"· copertura {a['observed_seconds']/3600:.2f} ore · {a['outages']} interruzioni "
               f"(circa {a['offline_seconds_estimate']/60:.1f} min)")
    for label, series in (("Download", bands), ("Upload", result["upload_bands"])):
        if len(series) >= 2:
            out.append(f"{label} migliore {series[0]['hours']} ({series[0]['median']} Mbps), "
                       f"peggiore {series[-1]['hours']} ({series[-1]['median']} Mbps)")
        else:
            out.append(f"{label} · fasce orarie in apprendimento.")
    for pattern in result["recurring"]:
        out.append(f"Ricorrenza {LABELS.get(pattern['kind'], pattern['kind'])} · "
                   f"{pattern['hours']} · {pattern['episodes']} episodi in {pattern['days']} giorni")
    out.append(f"Test nel periodo {costs['period_payload_bytes']/1e6:.2f} MB · sonde stimate "
               f"{costs['period_probe_estimate_bytes']/1e6:.2f} MB · budget {costs['monthly_budget_gb']} GB/mese")
    ledger = costs["ledger"]
    out.append(f"Mese UTC {costs['utc_month']} · dati test {ledger.get('payload', 0)/1e6:.2f} MB · "
               f"consumo prudenziale {ledger.get('charged', 0)/1e6:.2f} MB · "
               f"prenotazioni non chiuse {ledger.get('unsettled', 0)/1e6:.2f} MB")
    if costs["monthly_estimate_bytes"] is not None:
        out.append(f"Proiezione a piena frequenza {costs['monthly_estimate_bytes']/1e9:.2f} GB/mese "
                   f"su {costs['projection_samples']} test regolari, verifiche extra escluse.")
    out.append("Giorno locale   TCP ms    ↓ Mbps   ↑ Mbps   Disponibile %")
    for d in result["trend"]:
        out.append(f"{d['day']}   {_n(d['tcp_hourly_median_ms']):>7}   {_n(d['download']):>7}  "
                   f"{_n(d['upload']):>7}    {_n(d['availability_pct']):>7}")
    return "\n".join(out + (lines[:3] or ["Nessun incidente registrato nel periodo."]))
