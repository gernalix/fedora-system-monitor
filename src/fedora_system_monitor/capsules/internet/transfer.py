"""Capped LibreSpeed HTTPS transactions. No rate limiter, redirect or telemetry."""
from __future__ import annotations

from contextlib import closing
import http.client
import ipaddress
import os
import socket
import ssl
import threading
import time

from ..collectors.common import external
from .probes import midpoint, route, tcp
from .settings import MIB, SERVERS


class TestStopped(Exception):
    """Only public reason codes can escape the network worker."""


def server_address(config, server):
    result = external(config, ["getent", "ahostsv4", SERVERS[server]], timeout=2, max_output=4096)
    if result.ok:
        for line in result.stdout.splitlines():
            fields = line.split()
            if "STREAM" in fields and ipaddress.IPv4Address(fields[0]).is_global:
                return fields[0]
    raise TestStopped("server_dns")


class Connection(http.client.HTTPSConnection):
    """Resolve once via the system. Keep name checks and SNI on that same address."""
    def __init__(self, server, ip, deadline):
        super().__init__(SERVERS[server], timeout=3, context=ssl.create_default_context())
        self.ip = ip
        self.deadline = deadline
        self.bytes = {"download": 0, "upload": 0}
        self.phase_limit = deadline

    def remaining(self):
        remaining = self.phase_limit - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        return min(3., remaining)

    def connect(self):
        raw = socket.create_connection((self.ip, 443), timeout=self.remaining())
        try:
            raw.settimeout(self.remaining())
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        finally:
            raw.close()

    def arm(self):
        if self.sock is None:
            self.connect()
        self.sock.settimeout(self.remaining())

    def request_body(self, direction, size, block):
        """Count completed reads/writes, require complete server acknowledgment."""
        download = direction == "download"
        if download:
            resource = f"/backend/garbage.php?ckSize={size // MIB}&r={os.urandom(6).hex()}"
        else:
            resource = "/backend/empty.php"
        self.arm()
        started = time.monotonic()
        self.putrequest("GET" if download else "POST", resource, skip_accept_encoding=True)
        self.putheader("User-Agent", "Fedora-System-Monitor/1.3 (personal LibreSpeed measurement)")
        self.putheader("Cache-Control", "no-store")
        self.putheader("Accept-Encoding", "identity")
        if not download:
            self.putheader("Content-Type", "application/octet-stream")
            self.putheader("Content-Length", str(size))
        self.endheaders()
        if not download:
            for offset in range(0, size, len(block)):
                self.arm()
                chunk = block[:min(size - offset, len(block))]
                self.send(chunk)
                self.bytes["upload"] += len(chunk)
        self.arm()
        sock = self.sock
        with self.getresponse() as response:
            if response.status not in (200, 204):
                raise TestStopped(f"http_{response.status}")
            if response.getheader("Content-Encoding", "identity") != "identity":
                raise TestStopped("encoded")
            if download and response.getheader("Content-Type", "").split(";")[0] != "application/octet-stream":
                raise TestStopped("unexpected_content")
            limit = size if download else 4096
            count = 0
            while True:
                if sock.fileno() >= 0:
                    sock.settimeout(self.remaining())
                else:
                    self.remaining()
                chunk = response.read1(min(65536, limit - count + 1))
                if not chunk:
                    break
                count += len(chunk)
                self.bytes["download"] += len(chunk)
                if count > limit:
                    raise TestStopped("excess_body")
            if download and count != size:
                raise TestStopped("incomplete")
        elapsed = time.monotonic() - started
        if elapsed <= 0 or time.monotonic() > self.phase_limit:
            raise TimeoutError
        return elapsed


def _loaded(ip, stop, samples):
    while not stop.is_set() and len(samples) < 60:
        ms, _ = tcp(ip, .8)
        if not stop.is_set():
            samples.append(ms)
        stop.wait(.32)


def measure_direction(conn, direction, allowance, idle_ms):
    block = os.urandom(65536) if direction == "upload" else b""
    # Warm the TCP connection. The pilot informs volume, never the allowed rate.
    pilot = conn.request_body(direction, MIB, block)
    available = max(0, conn.phase_limit - time.monotonic())
    size_mib = min(allowance - 1, max(1, round(min(2.5, available * .5) / pilot * 1.6)))
    if size_mib < 1:
        raise TestStopped("budget")
    samples, stop = [], threading.Event()
    sampler = threading.Thread(target=_loaded, args=(conn.ip, stop, samples), daemon=True)
    sampler.start()
    try:
        elapsed = conn.request_body(direction, size_mib * MIB, block)
    finally:
        stop.set()
        sampler.join(1)
    # Application goodput includes HTTP request and acknowledgement, not DNS/TLS.
    # A too-short capped sample is explicitly a lower-confidence observation.
    reliable = elapsed >= max(.35, 4 * (idle_ms or 0) / 1000)
    return {"mbps": round(8 * size_mib * MIB / elapsed / 1e6, 3),
            "seconds": round(elapsed, 4), "bytes": size_mib * MIB, "pilot_seconds": round(pilot, 4),
            "loaded_ms": midpoint(samples), "loaded_samples": sum(x is not None for x in samples),
            "quality": "valid" if reliable else "short", "at_volume_limit": size_mib == allowance - 1}


def measure(config, identity, server, allowance):
    """Bound even partial attempts. No measurement failure is reported as zero."""
    policy = config["internet_quality"]
    started = time.monotonic()
    deadline = started + policy["speed_timeout_seconds"]
    output = {"server": server, "status": "ok", "download_bytes": 0, "upload_bytes": 0}
    conn = None
    try:
        ip = server_address(config, server)
        via = route(config, ip)
        if not via or set(identity["routes"]) != {via}:
            raise TestStopped("different_route")
        output["via"] = via
        idle = [tcp(ip, .7)[0] for _ in range(3)]
        output.update(idle_ms=midpoint(idle), idle_samples=sum(v is not None for v in idle))
        if output["idle_ms"] is None:
            raise TestStopped("server_connect")
        down = round(allowance * .56)
        conn = Connection(server, ip, deadline)
        with closing(conn):
            conn.phase_limit = time.monotonic() + (deadline - time.monotonic()) * .55
            output["download"] = measure_direction(conn, "download", down, output["idle_ms"])
            conn.phase_limit = deadline
            if route(config, ip) != via:
                raise TestStopped("route_changed")
            output["upload"] = measure_direction(conn, "upload", allowance - down, output["idle_ms"])
            if route(config, ip) != via:
                raise TestStopped("route_changed")
    except TestStopped as exc:
        output["status"] = str(exc)
    except TimeoutError:
        output["status"] = "timeout"
    except (OSError, http.client.HTTPException, ValueError) as exc:
        output["status"] = type(exc).__name__
    finally:
        if conn:
            conn.close()
            output.update(download_bytes=conn.bytes["download"], upload_bytes=conn.bytes["upload"])
    output["seconds"] = round(time.monotonic() - started, 3)
    return output
