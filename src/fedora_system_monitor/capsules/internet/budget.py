"""Scheduling and conservative, crash-safe accounting for the five-minute worker."""
from __future__ import annotations

import calendar
from datetime import datetime, timezone
import math
from pathlib import Path
import re
import time

from ..collectors.common import external
from ..command import LockUnavailable, exclusive_lock
from .settings import MIB, NAMESPACE
from .transfer import measure


def counters(interface):
    if not interface or not re.fullmatch(r"[a-zA-Z0-9._-]{1,15}", interface):
        return None
    try:
        base = Path("/sys/class/net") / interface / "statistics"
        return tuple(int((base / name).read_text()) for name in ("rx_bytes", "tx_bytes"))
    except (ValueError, OSError):
        return None


def deltas(before, after):
    if not before or not after or any(b < a for a, b in zip(before, after)):
        return None
    return tuple(b - a for a, b in zip(before, after))


def _socket_totals(config):
    # No addresses, command lines or socket data are persisted. A process is
    # attributed only to an established TCP socket with increasing byte counters.
    result = external(config, ["ss", "-tHinp", "state", "established"],
                      timeout=.7, max_output=262144)
    totals = {}
    if result.ok:
        for item in re.split(r"\n(?=\S)", result.stdout):
            owner = re.search(r'users:\(\("([\w.+-]{1,40})",pid=(\d+),fd=(\d+)', item)
            if owner:
                totals[owner.groups()] = sum(map(int, re.findall(r"bytes_(?:received|acked):(\d+)", item)))
    return totals


def busy_sources(config):
    first = _socket_totals(config)
    if not first:
        return []
    started = time.monotonic()
    time.sleep(.45)
    last = _socket_totals(config)
    seconds = time.monotonic() - started
    totals = {}
    for key in last.keys() & first.keys():
        delta = last[key] - first[key]
        if delta > 0:
            totals[key[0]] = totals.get(key[0], 0) + delta
    return [{"process": name, "mbps": round(8 * total / seconds / 1e6, 2)}
            for name, total in sorted(totals.items(), key=lambda item: -item[1])[:3]
            if 8 * total / seconds >= 1e6]


def busy(policy, rates):
    return any(rates.get(key, 0) >= policy["busy_" + key]
               for key in ("download_mbps", "upload_mbps"))


def traffic(identity):
    interface = identity["interface"]
    first = counters(interface)
    started = time.monotonic()
    time.sleep(1.2)
    delta = deltas(first, counters(interface))
    elapsed = time.monotonic() - started
    if delta is None or elapsed <= 0:
        return None
    return {key: round(8 * v / elapsed / 1e6, 3)
            for key, v in zip(("download_mbps", "upload_mbps"), delta)}


def month(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m")


def probe_volume(policy, duration):
    count = math.ceil(policy["ping_count"] * policy["minute_seconds"] / policy["detail_seconds"])
    return math.ceil(duration * ((2400 + count * 880) / policy["minute_seconds"] +
                                 4000 / policy["detail_seconds"]))


def plan(policy, ledger, now, diagnostic):
    """Leave room for small probes/overhead and independent confirmation."""
    instant = datetime.fromtimestamp(now, timezone.utc)
    days = calendar.monthrange(instant.year, instant.month)[1]
    duration = 86400 * days
    budget = int(policy["monthly_gb"] * 1e9)
    probes = probe_volume(policy, duration)
    remaining = max(0, budget - probes - ledger.get("charged", 0))
    left = duration - ((instant.day - 1) * 86400 + instant.hour * 3600 +
                       instant.minute * 60 + instant.second)
    slots = max(1, math.ceil(left / policy["speed_seconds"]))
    if left <= policy["speed_timeout_seconds"] + 5:
        return 0
    allowance = min(policy["max_test_mib"], int((remaining / slots * .94 - 65536) / (1.18 * MIB)))
    if diagnostic:
        allowance = min(allowance, 24)
    return max(0, allowance) if allowance >= 8 else 0


def charge(payload, observed):
    # Observed underlay also includes concurrent user traffic. Never call it
    # exact test traffic. It is an upper estimate, not the application payload.
    return max(math.ceil(payload * 1.18) + 65536, observed or 0)


def _save(db, key, state):
    db.set_state(key, state, namespace=NAMESPACE)


def _run(config, db, detail, now):
    policy = config["internet_quality"]
    identity = detail["path"]
    ledger_key = "budget:" + month(now)
    ledger = db.get_state(ledger_key, {}, namespace=NAMESPACE)
    request = db.get_state("diagnostic", {}, namespace=NAMESPACE)
    diagnostic = bool(request and request["due"] <= now < request["until"]
                      and request["path"] == identity["id"]
                      and request["id"] != ledger.get("last_diagnostic"))
    slot = int(now // policy["speed_seconds"])
    if not diagnostic and (ledger.get("slot") == slot or now < ledger.get("next_regular", 0)):
        return None
    if now < ledger.get("not_before", 0):
        return None
    server = policy["secondary" if diagnostic else "primary"]
    context = {"path": identity, "server": server, "diagnostic": diagnostic,
               "slot": slot, "at": int(now)}
    if diagnostic:
        context["reason"] = request["kind"]
    if now < ledger.get("backoff", {}).get(server, 0):
        return {**context, "status": "backoff"}
    if identity["metered"] != "no":
        return {**context, "status": "metered_or_unknown"}
    if not identity["identified"] or identity["link"] not in ("wifi", "ethernet"):
        return {**context, "status": "unknown_path"}
    if detail.get("responding") == 0 and detail.get("tcp_ms") is None:
        return {**context, "status": "no_connectivity"}
    if detail.get("overloaded"):
        return {**context, "status": "host_busy"}
    limit = plan(policy, ledger, now, diagnostic)
    if not limit:
        return {**context, "status": "budget"}
    interface = identity["interface"]
    current = traffic(identity)
    if current is None:
        return {**context, "status": "counters_unavailable"}
    context["pretest"] = current
    if busy(policy, current):
        context["sources"] = busy_sources(config)
        return {**context, "status": "busy"}
    # A previous completed test can itself account for much of the five-minute
    # average. The short independent check above is always required.
    if busy(policy, detail.get("rates", {}).get(interface, {})):
        return {**context, "status": "busy_interval"}
    before = counters(interface)
    if before is None:
        return {**context, "status": "counters_unavailable"}
    reserved = charge(limit * MIB, None)
    ledger["charged"] = ledger.get("charged", 0) + reserved
    ledger["attempts"] = ledger.get("attempts", 0) + 1
    ledger["unsettled"] = ledger.get("unsettled", 0) + reserved
    ledger["not_before"] = now + min(240, policy["diagnostic_seconds"] - 30)
    if diagnostic:
        ledger["last_diagnostic"] = request["id"]
    else:
        ledger["slot"] = slot
        # A deferred slot must not be followed by another heavy test minutes later.
        ledger["next_regular"] = now + policy["speed_seconds"] * .75
    # A killed worker cannot spend the same allowance again after restart.
    _save(db, ledger_key, ledger)
    measured = measure(config, identity, server, limit)
    delta = deltas(before, counters(interface))
    observed = sum(delta) if delta is not None else None
    payload = measured["download_bytes"] + measured["upload_bytes"]
    used = charge(payload, observed)
    if observed is None:
        used = max(reserved, used)
        measured["interference"] = "counters_unavailable"
    elif observed > payload * 1.35 + MIB:
        measured["interference"] = "concurrent_traffic_or_retransmission"
    ledger["charged"] += used - reserved
    ledger["unsettled"] -= reserved
    ledger["payload"] = ledger.get("payload", 0) + payload
    ledger["underlay"] = ledger.get("underlay", 0) + (observed or 0)
    if measured["status"] in ("http_401", "http_403", "http_429"):
        ledger.setdefault("backoff", {})[server] = now + 86400
    _save(db, ledger_key, ledger)
    return {**context, **measured, "payload": payload, "underlay": observed,
            "charged": used, "limit_mib": limit}


def scheduled(config, db, detail, now):
    lock = Path(config["monitor"]["lock_path"])
    try:
        with exclusive_lock(lock.with_name(lock.name + ".internet"), timeout=0):
            return _run(config, db, detail, now)
    except LockUnavailable:
        return None
