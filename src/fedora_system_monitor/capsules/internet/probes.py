"""Light probes use the kernel's routes and the local resolver, without binding."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import ipaddress
import json
import math
from pathlib import Path
import re
import socket
from statistics import median
import time

from ..collectors.common import external, operator_external
from .settings import TARGETS


def midpoint(values):
    sample = [v for v in values if v is not None and math.isfinite(v)]
    return round(median(sample), 3) if sample else None


def _fingerprint(*parts):
    return sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]


def tcp(ip, timeout):
    started = time.monotonic()
    try:
        with socket.create_connection((ip, 443), timeout=timeout):
            return round(1000 * (time.monotonic() - started), 3), "ok"
    except OSError as exc:
        return None, type(exc).__name__


def ping(config, host, count, offset=0):
    if not host:
        return None
    try:
        address = str(ipaddress.IPv4Address(host))
    except ValueError:
        return None
    # Fast ICMP bursts produced spurious multi-target loss on this VPN.
    # Split the window across minute ticks. Stagger probes to avoid synchronized bursts.
    if offset:
        time.sleep(offset)
    deadline = 2 + count
    result = external(config, ["ping", "-4", "-n", "-c", str(count), "-i", "0.93",
                               "-W", "1", address],
                      env={"LC_ALL": "C"}, timeout=deadline + 0.4, max_output=16384)
    if result.returncode not in (0, 1):
        return None  # No ping socket, unsupported flags, no route, etc. are not 100% loss.
    totals = re.search(r"(\d+) packets transmitted, (\d+) received", result.stdout)
    if not totals:
        return None
    sent, received = map(int, totals.groups())
    if sent != count or not 0 <= received <= sent:
        return None
    rtt = {}
    for seq, ms in re.findall(r"icmp_seq=(\d+).*?time[=<]([\d.]+)\s*ms", result.stdout):
        rtt[int(seq)] = float(ms)
    # Mean absolute consecutive RTT difference, not kernel RTT standard deviation.
    changes = [abs(ms - rtt[seq - 1]) for seq, ms in rtt.items() if seq - 1 in rtt]
    return {"sent": sent, "received": received, "ms": midpoint(rtt.values()),
            "jitter_ms": round(sum(changes) / len(changes), 3) if changes else None}


def resolve(config, domain):
    # The DNS service already configured by Fedora/VPN, with local cache bypass
    # per request only. No fallback to a public resolver and no answer recorded.
    result = external(config, ["resolvectl", "--cache=no", "--search=no", "--type=A",
                               "query", domain], timeout=2.5, env={"LC_ALL": "C"})
    if result.missing or "not available" in result.stderr or "Failed to connect" in result.stderr:
        return {"method": "unavailable", "ms": None, "ok": None}
    timing = re.search(r"acquired via protocol \S+ in ([0-9.]+)([a-zµ]+)", result.stdout)
    ms = result.duration_ms
    if timing and timing[2] in ("ms", "s", "us", "µs"):
        ms = float(timing[1]) * {"s": 1000, "ms": 1, "us": .001, "µs": .001}[timing[2]]
    return {"method": "resolved", "ms": round(ms, 3) if result.ok else None, "ok": result.ok}


def route(config, ip):
    result = external(config, ["ip", "-j", "route", "get", ip], timeout=1)
    if result.ok:
        try:
            return json.loads(result.stdout)[0]["dev"]
        except (ValueError, KeyError, TypeError, IndexError):
            pass
    return None


def _express(config, routed):
    if not routed or not Path("/usr/local/bin/expressvpnctl").is_file():
        return "unverified", None
    result = operator_external(config, ["/usr/local/bin/expressvpnctl", "status"],
                               timeout=1.5, max_output=2048)
    if not result.ok:
        return "unverified", None
    if result.stdout.lower().startswith("disconnected"):
        return "disconnected", None
    connected = re.search(r"^Connected to (.+)$", result.stdout, re.M | re.I)
    protocol = re.search(r"Protocol in use:\s*([a-z0-9_-]+)", result.stdout, re.I)
    if connected:
        return ("connected", _fingerprint(connected[1], protocol[1] if protocol else None))
    return "unverified", None


def path(config, snapshot):
    """NetworkManager underlay and actual routed interfaces are distinct facts."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        routes = list(pool.map(lambda ip: route(config, ip), TARGETS.values()))
    interface = snapshot.get("uplink") or snapshot.get("device")
    underlay = snapshot.get("profile")
    via = [dev for dev in routes if dev]
    vpn = any(dev.startswith(("tun", "wg", "tailscale", "tap", "vpn", "ppp")) or
              (Path("/sys/class/net") / dev / "tun_flags").exists() for dev in via)
    express, location = _express(config, via)
    network = _fingerprint(underlay or snapshot.get("ssid"), snapshot.get("uplink_gateway")
                           or snapshot.get("gateway"), interface)
    return {
        "id": _fingerprint(network, routes, express, location),
        "network": network, "interface": interface, "routes": routes,
        "tunnel": vpn if via else None, "expressvpn": express, "router_vpn": "unverified",
        "metered": snapshot.get("metered", "unknown"), "link": snapshot.get("link"),
        "identified": bool(interface and underlay and len(via) == len(TARGETS)),
    }


def radio(config, device):
    if not device:
        return {}
    result = external(config, ["iw", "dev", device, "link"], timeout=1.5, env={"LC_ALL": "C"})
    if not result.ok:
        return {}
    values = {}
    for field, key in (("signal", "signal_dbm"), ("rx bitrate", "rx_mbps"), ("tx bitrate", "tx_mbps")):
        m = re.search(rf"{field}:\s*(-?[\d.]+)\s*(dBm|[GMK]Bit/s)", result.stdout, re.I)
        if m:
            values[key] = float(m[1]) * {"gbit/s": 1000, "kbit/s": .001}.get(m[2].lower(), 1)
    return values


def minute(config, snapshot):
    policy = config["internet_quality"]
    gateway = snapshot.get("uplink_gateway") or snapshot.get("gateway")
    count = math.ceil(policy["ping_count"] * policy["minute_seconds"] / policy["detail_seconds"])
    with ThreadPoolExecutor(max_workers=8) as pool:
        identity = pool.submit(path, config, snapshot)
        gw = pool.submit(ping, config, gateway, count)
        probes = {name: (pool.submit(tcp, ip, policy["tcp_timeout_seconds"]),
                         pool.submit(ping, config, ip, count, .18 * (i + 1)))
                  for i, (name, ip) in enumerate(TARGETS.items())}
        targets = {}
        for name, (tcp_future, icmp_future) in probes.items():
            ms, status = tcp_future.result()
            icmp = icmp_future.result()
            targets[name] = {"tcp_ms": ms, "tcp_status": status,
                             "icmp": icmp,
                             "icmp_ok": bool(icmp["received"]) if icmp else None}
    good = sum(t["tcp_ms"] is not None or bool(t["icmp_ok"]) for t in targets.values())
    return {"path": identity.result(), "gateway": gw.result(), "targets": targets,
            "tcp_ms": midpoint(t["tcp_ms"] for t in targets.values()), "reachable": good,
            "wifi_connected": snapshot.get("connected"), "nm": snapshot.get("connectivity"),
            "interval": policy["minute_seconds"], "probe_estimate_bytes": 2400 + count * 4 * 220}


def loss_summary(trains, minimum):
    valid = [t for t in trains.values() if t]
    enough = sum(t["sent"] >= minimum for t in valid)
    sent = sum(t["sent"] for t in valid)
    received = sum(t["received"] for t in valid)
    # Distinguish blocked ICMP on one remote from shared path impairment.
    responding = [t for t in valid if t["received"]]
    return {"sent": sent, "received": received,
            "loss_pct": round(100 * (sent - received) / sent, 3) if sent else None,
            "responding": len(responding), "sufficient": enough >= 2,
            "jitter_ms": midpoint(t["jitter_ms"] for t in valid),
            "icmp_ms": midpoint(t["ms"] for t in valid)}


def combine(trains):
    observations = [item for item in trains if item]
    if not observations:
        return None
    return {"sent": sum(t["sent"] for t in observations),
            "received": sum(t["received"] for t in observations),
            "ms": midpoint(t["ms"] for t in observations),
            "jitter_ms": midpoint(t["jitter_ms"] for t in observations)}


def detail(config, snapshot, rates, recent):
    count = config["internet_quality"]["ping_count"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        identity = pool.submit(path, config, snapshot)
        dns = [pool.submit(resolve, config, name) for name in ("example.org", "www.iana.org")]
        wifi = pool.submit(radio, config, snapshot.get("device"))
        answers = [future.result() for future in dns]
    current = [sample for sample in recent if sample["path"]["id"] == identity.result()["id"]]
    results = {name: combine(s["targets"][name].get("icmp") for s in current) for name in TARGETS}
    gateway = combine(s["gateway"] for s in current)
    return {"path": identity.result(), "gateway": gateway, "targets": results,
            **loss_summary(results, max(20, math.ceil(.8 * count))), "dns": answers,
            "tcp_ms": midpoint(s["tcp_ms"] for s in current),
            "dns_ms": midpoint(test["ms"] for test in answers),
            "radio": wifi.result(), "rates": rates, "probe_estimate_bytes": 4000}
