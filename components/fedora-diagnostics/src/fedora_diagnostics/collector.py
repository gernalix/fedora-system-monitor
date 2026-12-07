from __future__ import annotations

import csv
import fcntl
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .privacy import Sanitizer, scan_tree


FORMAT_VERSION = "2"
SCRIPT_VERSION = "1.1.0"
API_TIMEOUT = 20
COMMAND_TIMEOUT = 20
MAX_TOTAL_POINTS = 1_500_000
CSV_HEADER = ["timestamp_unix", "timestamp_utc", "query_id", "metric", "labels_json", "unit", "value"]


def utc_iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")


def adaptive_step(hours: int) -> int:
    if hours <= 6:
        return 15
    if hours <= 24:
        return 30
    if hours <= 72:
        return 60
    if hours <= 168:
        return 120
    return 600


class CollectionError(RuntimeError):
    pass


class DiagnosticsCollector:
    def __init__(
        self,
        start: float,
        end: float,
        output: Path,
        queries_path: Path,
        quiet: bool = False,
        fan_analysis: bool = False,
        fan_queries_path: Path | None = None,
    ) -> None:
        self.start = start
        self.end = end
        self.hours = max(1, round((end - start) / 3600))
        self.step = adaptive_step(self.hours)
        self.output = output
        self.queries_path = queries_path
        self.fan_analysis = fan_analysis
        self.fan_queries_path = fan_queries_path
        self.quiet = quiet
        self.username = os.environ.get("SUDO_USER") or os.environ.get("USER") or str(os.getuid())
        self.hostname = socket.gethostname()
        self.home = str(Path.home())
        self.sanitizer = Sanitizer(self.username, self.hostname, self.home)
        self.commands: list[dict[str, Any]] = []
        self.query_log: list[dict[str, Any]] = []
        self.query_counts = {"successful": 0, "empty": 0, "failed": 0}
        self.required_query_failures = 0
        self.partial_errors: list[str] = []
        self.missing_tools: list[str] = []
        self.warnings: list[str] = []
        self.omitted_security = [
            "personal file contents", "shell history", "process command lines", "browser data",
            "Uptime Kuma database and credentials", "MegaVault contents", "environment secrets",
            "Wi-Fi SSID", "private keys", "cookies and tokens",
        ]
        self.sample_values: dict[str, list[float]] = defaultdict(list)
        self.series_values: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.total_points = 0
        self.earliest_sample: float | None = None
        self.latest_sample: float | None = None
        self.availability_earliest: float | None = None
        self.availability_latest: float | None = None
        self.prometheus_url = os.environ.get("FEDORA_DIAGNOSTICS_PROMETHEUS_URL", "http://127.0.0.1:9090").rstrip("/")

    def progress(self, message: str) -> None:
        if not self.quiet:
            print(f"[fedora-diagnostics] {message}", flush=True)

    def safe_write_text(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(self.sanitizer.text(text), encoding="utf-8")
        path.chmod(0o600)

    def safe_write_json(self, path: Path, value: Any) -> None:
        self.safe_write_text(path, json.dumps(self.sanitizer.obj(value), indent=2, sort_keys=True) + "\n")

    def run(self, argv: list[str], timeout: int = COMMAND_TIMEOUT, optional: bool = True) -> str:
        tool = argv[0]
        if not (Path(tool).is_absolute() or shutil.which(tool)):
            if tool not in self.missing_tools:
                self.missing_tools.append(tool)
            return f"UNAVAILABLE: command not installed: {tool}\n"
        started = time.monotonic()
        record: dict[str, Any] = {"argv": argv, "timeout_seconds": timeout}
        try:
            completed = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=timeout,
                env={**os.environ, "LC_ALL": "C", "LANG": "C"},
                check=False,
            )
            record["exit_code"] = completed.returncode
            output = completed.stdout
            if completed.returncode and not optional:
                self.partial_errors.append(f"command failed ({completed.returncode}): {' '.join(argv)}")
        except subprocess.TimeoutExpired as exc:
            record["exit_code"] = 124
            record["timed_out"] = True
            output = (exc.stdout or "") + f"\nTIMEOUT after {timeout}s\n"
            if not optional:
                self.partial_errors.append(f"command timed out: {' '.join(argv)}")
        except OSError as exc:
            record["exit_code"] = 127
            output = f"UNAVAILABLE: {exc}\n"
            if not optional:
                self.partial_errors.append(f"command unavailable: {' '.join(argv)}: {exc}")
        record["duration_ms"] = round((time.monotonic() - started) * 1000, 2)
        self.commands.append(record)
        return output

    def command_report(self, entries: list[tuple[str, list[str], int, bool]]) -> str:
        chunks: list[str] = []
        for title, argv, timeout, optional in entries:
            chunks.append(f"===== {title} =====\n$ {' '.join(argv)}\n{self.run(argv, timeout, optional).rstrip()}\n")
        return "\n".join(chunks)

    def api(self, endpoint: str, params: dict[str, Any]) -> dict[str, Any]:
        query = urllib.parse.urlencode(params)
        request = urllib.request.Request(
            f"{self.prometheus_url}{endpoint}?{query}",
            headers={"Accept": "application/json", "User-Agent": f"fedora-diagnostics/{SCRIPT_VERSION}"},
        )
        with urllib.request.urlopen(request, timeout=API_TIMEOUT) as response:
            if response.status != 200:
                raise CollectionError(f"HTTP {response.status}")
            data = json.load(response)
        if data.get("status") != "success":
            raise CollectionError(str(data.get("error") or data.get("status")))
        return data

    def export_query_set(self, queries_path: Path, metrics_dir: Path, raw_filename: str) -> list[dict[str, Any]]:
        queries = json.loads(queries_path.read_text(encoding="utf-8"))
        raw: dict[str, Any] = {"api": "/api/v1/query_range", "step_seconds": self.step, "queries": []}
        metrics_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        query_items: list[dict[str, Any]] = []
        for category, definitions in queries.items():
            csv_path = metrics_dir / f"{category}.csv"
            category_rows: list[list[Any]] = []
            for definition in definitions:
                query_id = definition["id"]
                params = {"query": definition["promql"], "start": f"{self.start:.3f}", "end": f"{self.end:.3f}", "step": self.step}
                item: dict[str, Any] = {"category": category, "id": query_id, "promql": definition["promql"], "params": params, "optional": definition["optional"]}
                try:
                    response = self.api("/api/v1/query_range", params)
                    result = response.get("data", {}).get("result", [])
                    points = sum(len(series.get("values", [])) for series in result)
                    item.update({"status": "success" if points else "empty", "series": len(result), "points_received": points, "response": response.get("data", {})})
                    if not points:
                        self.query_counts["empty"] += 1
                        if not definition["optional"]:
                            self.required_query_failures += 1
                            self.warnings.append(f"required query returned no data: {query_id}")
                    else:
                        self.query_counts["successful"] += 1
                    remaining = max(0, MAX_TOTAL_POINTS - self.total_points)
                    stride = max(1, (points + max(remaining, 1) - 1) // max(remaining, 1)) if points > remaining else 1
                    if stride > 1:
                        item["additional_downsample_stride"] = stride
                        self.warnings.append(f"point budget downsampling applied to {query_id}: stride {stride}")
                    for series in result:
                        labels = self.sanitizer.obj(series.get("metric", {}))
                        metric_name = labels.pop("__name__", query_id)
                        sanitized_labels = json.dumps(labels, sort_keys=True, separators=(",", ":"))
                        for index, pair in enumerate(series.get("values", [])):
                            if index % stride:
                                continue
                            timestamp = float(pair[0])
                            try:
                                numeric = float(pair[1])
                            except (TypeError, ValueError):
                                continue
                            category_rows.append([timestamp, utc_iso(timestamp), query_id, metric_name, sanitized_labels, definition["unit"], format(numeric, ".12g")])
                            self.sample_values[query_id].append(numeric)
                            self.series_values[query_id].append({"timestamp": timestamp, "value": numeric, "labels": labels})
                            self.total_points += 1
                            self.earliest_sample = timestamp if self.earliest_sample is None else min(self.earliest_sample, timestamp)
                            self.latest_sample = timestamp if self.latest_sample is None else max(self.latest_sample, timestamp)
                            if query_id == "target_up" and labels.get("job") == "node":
                                self.availability_earliest = timestamp if self.availability_earliest is None else min(self.availability_earliest, timestamp)
                                self.availability_latest = timestamp if self.availability_latest is None else max(self.availability_latest, timestamp)
                except (OSError, ValueError, CollectionError, urllib.error.URLError) as exc:
                    item.update({"status": "failed", "error": str(exc)})
                    self.query_counts["failed"] += 1
                    if not definition["optional"]:
                        self.required_query_failures += 1
                        self.warnings.append(f"required query failed: {query_id}: {exc}")
                self.query_log.append({key: value for key, value in item.items() if key != "response"})
                raw["queries"].append(item)
                query_items.append(item)
            category_rows.sort(key=lambda row: (row[0], row[2], row[4]))
            with csv_path.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(CSV_HEADER)
                for row in category_rows:
                    writer.writerow([f"{row[0]:.3f}", *row[1:]])
            csv_path.chmod(0o600)
        self.safe_write_json(metrics_dir / raw_filename, raw)
        return query_items

    def collect_metrics(self, root: Path) -> None:
        self.progress(f"exporting Prometheus range data with adaptive step {self.step}s")
        self.export_query_set(self.queries_path, root / "metrics", "raw_queries.json")

    def collect_system(self, root: Path) -> None:
        self.progress("collecting bounded host state and journal evidence")
        since = utc_iso(self.start)
        until = utc_iso(self.end)
        system_dir = root / "system"
        logs_dir = root / "logs"
        monitoring_dir = root / "monitoring"
        for directory in (system_dir, logs_dir, monitoring_dir):
            directory.mkdir(mode=0o700)

        reports: dict[str, list[tuple[str, list[str], int, bool]]] = {
            "system_info.txt": [("hostnamectl", ["hostnamectl"], 10, True), ("uptime", ["uptime"], 10, False), ("CPU", ["lscpu"], 10, True)],
            "os_release.txt": [("Fedora release", ["cat", "/etc/os-release"], 5, False)],
            "kernel.txt": [("kernel", ["uname", "-a"], 5, False), ("cmdline redacted by sanitizer", ["cat", "/proc/cmdline"], 5, True)],
            "mounts.txt": [("findmnt", ["findmnt", "-rn", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS"], 15, False), ("df", ["df", "-hT"], 15, False)],
            "block_devices.txt": [("lsblk", ["lsblk", "-e7", "-o", "NAME,TYPE,SIZE,FSTYPE,LABEL,MOUNTPOINTS,MODEL"], 15, False)],
            "memory_state.txt": [("free", ["free", "-h"], 5, False), ("vmstat", ["vmstat", "1", "3"], 10, True), ("pressure", ["sh", "-c", "for f in /proc/pressure/*; do echo ===$f===; cat $f; done"], 5, True)],
            "network_state.txt": [("addresses", ["ip", "-brief", "address"], 10, False), ("routes", ["ip", "route"], 10, False), ("sockets", ["ss", "-s"], 10, True)],
            "failed_units.txt": [("failed units", ["systemctl", "--failed", "--no-pager", "--plain"], 15, False)],
            "relevant_services.txt": [("service states", ["systemctl", "show", "prometheus.service", "prometheus-node-exporter.service", "fedora-system-monitor-events.service", "fedora-system-monitor-prometheus.service", "-p", "Id", "-p", "ActiveState", "-p", "SubState", "-p", "UnitFileState", "-p", "NRestarts"], 15, False)],
            "package_history.txt": [("DNF history", ["dnf5", "history", "list"], 20, True), ("recent RPM installs", ["rpm", "-qa", "--last"], 20, True), ("monitor packages", ["rpm", "-q", "prometheus", "node-exporter"], 10, False)],
            "containers.txt": [("Podman containers", ["podman", "ps", "--all", "--format", "{{.ID}} {{.Names}} {{.Image}} {{.Status}}"], 15, True), ("Docker service", ["systemctl", "show", "docker.service", "-p", "LoadState", "-p", "ActiveState"], 10, True)],
            "storage_health.txt": [("NVMe list", ["nvme", "list"], 15, True), ("NVMe smart log", ["nvme", "smart-log", "/dev/nvme0"], 15, True), ("SMART scan", ["smartctl", "--scan-open"], 20, True)],
        }
        for filename, entries in reports.items():
            self.safe_write_text(system_dir / filename, self.command_report(entries))

        logs: dict[str, list[tuple[str, list[str], int, bool]]] = {
            "kernel_errors.txt": [("kernel priority err..alert", ["journalctl", "-k", "--since", since, "--until", until, "-p", "err..alert", "--no-pager", "-o", "short-iso-precise"], 30, True)],
            "system_errors.txt": [("system priority err..alert", ["journalctl", "--since", since, "--until", until, "-p", "err..alert", "--no-pager", "-o", "short-iso-precise"], 45, True)],
            "prometheus.log": [("Prometheus journal", ["journalctl", "-u", "prometheus.service", "--since", since, "--until", until, "--no-pager", "-o", "short-iso-precise"], 30, True)],
            "node_exporter.log": [("Node Exporter journal", ["journalctl", "-u", "prometheus-node-exporter.service", "--since", since, "--until", until, "--no-pager", "-o", "short-iso-precise"], 30, True)],
            "fedora_system_monitor.log": [("Fedora System Monitor", ["journalctl", "-u", "fedora-system-monitor-events.service", "-u", "fedora-system-monitor-collect@*.service", "--since", since, "--until", until, "--no-pager", "-o", "short-iso-precise"], 30, True)],
            "backup_errors.txt": [("backup/restic errors", ["journalctl", "--since", since, "--until", until, "-p", "err..alert", "--grep", "backup|restic", "--case-sensitive=no", "--no-pager", "-o", "short-iso-precise"], 30, True)],
        }
        for filename, entries in logs.items():
            self.safe_write_text(logs_dir / filename, self.command_report(entries))

        # Raw YAML can contain inline credentials in scalar, flow or block form.
        # Keep archive filenames stable, but never open either configuration.
        for filename in ("prometheus_config_sanitized.yml", "prometheus_rules.yml"):
            self.safe_write_text(monitoring_dir / filename,
                                 "OMITTED: raw Prometheus configuration and rules intentionally not read.\n")
        try:
            targets = self.api("/api/v1/targets", {"state": "active"})
        except Exception as exc:  # API failure is already represented by required metric failures.
            targets = {"status": "unavailable", "error": str(exc)}
        self.safe_write_json(monitoring_dir / "prometheus_targets.json", targets)
        self.safe_write_text(monitoring_dir / "service_status.txt", self.command_report(reports["relevant_services.txt"]))
        kuma = (
            "Uptime Kuma configuration, credentials, database, URLs, and monitor definitions were intentionally not read.\n"
            "Prometheus remains independent. The following local sender state is safe to report:\n\n"
            + self.command_report([
                ("Fedora monitor timers", ["systemctl", "is-active", "fedora-system-monitor-fast.timer", "fedora-system-monitor-hourly.timer", "fedora-system-monitor-daily.timer", "fedora-system-monitor-weekly.timer"], 10, True),
                ("Fedora monitor event sender", ["systemctl", "show", "fedora-system-monitor-events.service", "-p", "ActiveState", "-p", "SubState", "-p", "NRestarts"], 10, True),
            ])
        )
        self.safe_write_text(monitoring_dir / "uptime_kuma_summary.txt", kuma)

    def service_state(self, unit: str) -> dict[str, str]:
        def call(action: str) -> str:
            result = subprocess.run(["systemctl", action, unit], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5, check=False)
            return result.stdout.strip() or "unknown"
        try:
            return {"active": call("is-active"), "enabled": call("is-enabled")}
        except (OSError, subprocess.TimeoutExpired):
            return {"active": "unknown", "enabled": "unknown"}

    def values_summary(self, query_id: str) -> dict[str, float] | None:
        values = self.sample_values.get(query_id, [])
        if not values:
            return None
        return {"average": sum(values) / len(values), "peak": max(values), "latest": values[-1], "samples": len(values)}

    def build_summary(self, root: Path) -> dict[str, Any]:
        fs_latest: dict[str, dict[str, Any]] = {}
        for row in self.series_values.get("filesystem_available_percent", []):
            mountpoint = row["labels"].get("mountpoint", "unknown")
            if mountpoint not in fs_latest or row["timestamp"] >= fs_latest[mountpoint]["timestamp"]:
                fs_latest[mountpoint] = row
        filesystems = [
            {"mountpoint": mount, "available_percent": row["value"], "device": row["labels"].get("device"), "fstype": row["labels"].get("fstype")}
            for mount, row in sorted(fs_latest.items())
        ]
        network_bytes = 0.0
        for query_id in ("network_receive_bytes_per_second", "network_transmit_bytes_per_second"):
            network_bytes += sum(self.sample_values.get(query_id, [])) * self.step
        failed_text = (root / "system" / "failed_units.txt").read_text(errors="replace")
        failed_count = sum(1 for line in failed_text.splitlines() if ".service" in line or ".mount" in line or ".timer" in line)
        system_errors = (root / "logs" / "system_errors.txt").read_text(errors="replace")
        summary = {
            "period": {
                "requested_start_utc": utc_iso(self.start), "requested_end_utc": utc_iso(self.end),
                "effective_start_utc": utc_iso(self.availability_earliest) if self.availability_earliest else None,
                "effective_end_utc": utc_iso(self.availability_latest) if self.availability_latest else None,
                "step_seconds": self.step,
            },
            "host": {"hostname": "<HOST>", "fedora_version": self._os_release_value("PRETTY_NAME"), "kernel": os.uname().release, "cpu_logical": os.cpu_count()},
            "uptime_seconds": (self.values_summary("uptime_seconds") or {}).get("latest"),
            "cpu_percent": self.values_summary("cpu_total_percent"),
            "ram_total_bytes": (self.values_summary("memory_total_bytes") or {}).get("latest"),
            "ram_used_percent": self.values_summary("memory_used_percent"),
            "swap_used_percent": self.values_summary("swap_used_percent"),
            "filesystems": filesystems,
            "minimum_current_filesystem_free_percent": min((item["available_percent"] for item in filesystems), default=None),
            "critical_filesystems": [item for item in filesystems if item["available_percent"] < 10],
            "peak_load_1m": (self.values_summary("load_1m") or {}).get("peak"),
            "network_traffic_estimated_bytes": network_bytes,
            "relevant_error_lines": sum(1 for line in system_errors.splitlines() if line and not line.startswith(("=", "$", "-- No entries"))),
            "failed_systemd_units": failed_count,
            "services": {
                "prometheus": self.service_state("prometheus.service"),
                "node_exporter": self.service_state("prometheus-node-exporter.service"),
                "fedora_system_monitor": self.service_state("fedora-system-monitor-events.service"),
            },
            "queries": self.query_counts,
            "warnings": self.warnings,
            "sanitization": {"applied": True, "redaction_counts": self.sanitizer.counts},
        }
        if self.fan_analysis:
            overview_path = root / "fan-diagnostics" / "overview.json"
            try:
                summary["fan_analysis"] = json.loads(overview_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, json.JSONDecodeError):
                summary["fan_analysis"] = {"status": "unavailable"}
        self.safe_write_json(root / "summary.json", summary)
        return summary

    @staticmethod
    def _os_release_value(key: str) -> str | None:
        try:
            for line in Path("/etc/os-release").read_text().splitlines():
                if line.startswith(key + "="):
                    return line.split("=", 1)[1].strip().strip('"')
        except OSError:
            pass
        return None

    def write_readme_and_privacy(self, root: Path) -> None:
        readme = f"""Fedora Diagnostics archive format {FORMAT_VERSION}\nScript version: {SCRIPT_VERSION}\nRequested period: {utc_iso(self.start)} to {utc_iso(self.end)}\nPrometheus query step: {self.step} seconds\nFan and power analysis: {'enabled' if self.fan_analysis else 'disabled'}\n\nThis archive contains selected historical metrics, bounded command output, service journals, and monitoring service summaries. Raw Prometheus configuration and rules are intentionally not read. Fan analysis adds bounded CPU, GPU, fan, power, scheduling, and process-name telemetry without command-line arguments. It does not contain a raw Prometheus TSDB copy. CSV timestamps are UTC and Unix epoch seconds. Partial unavailability is recorded in manifest.json.\n\nExit codes: 0 complete archive, 1 partial archive, 2 invalid CLI, 3 concurrent run, 4 output/storage error, 5 archive validation error.\n"""
        privacy = """Privacy controls applied\n\nCollected: selected host metrics, bounded system state, error journals, monitoring service state, Prometheus target summaries, and package/container metadata.\nOmitted: raw Prometheus configuration/rules (which may contain inline credentials), personal file contents, shell history, full process command lines, browser data, MegaVault content, Uptime Kuma credentials/database, private keys, cookies, and secret environment values.\nRedacted: username, home path, hostname, public IP addresses, MAC addresses, email addresses, UUIDs, SSIDs, and suspicious secret parameters. Private and loopback IP addresses may remain for technical diagnosis.\nA high-confidence secret scan runs before archive creation. Affected files are replaced with an omission notice and recorded in manifest.json. Review the archive before sharing because heuristic sanitization cannot guarantee removal of every sensitive datum.\n"""
        self.safe_write_text(root / "README.txt", readme)
        self.safe_write_text(root / "privacy_report.txt", privacy)

    def file_inventory(self, root: Path) -> list[dict[str, Any]]:
        inventory = []
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                inventory.append({"path": str(path.relative_to(root)), "size_bytes": path.stat().st_size})
        return inventory

    def write_checksums(self, root: Path) -> None:
        lines = []
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink() and path.name != "checksums.sha256":
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                lines.append(f"{digest}  {path.relative_to(root)}")
        self.safe_write_text(root / "checksums.sha256", "\n".join(lines) + "\n")

    def collect(self, staging_parent: Path, archive_root_name: str) -> tuple[Path, int]:
        root = staging_parent / archive_root_name
        root.mkdir(mode=0o700)
        self.write_readme_and_privacy(root)
        self.collect_metrics(root)
        self.collect_system(root)
        if self.fan_analysis:
            if self.fan_queries_path is None:
                raise CollectionError("fan analysis query file is unavailable")
            from .fan_analysis import collect_fan_analysis

            collect_fan_analysis(self, root, self.fan_queries_path)
        self.build_summary(root)
        self.progress("running heuristic privacy scan")
        findings = scan_tree(root)
        if findings:
            self.warnings.append(f"privacy scan omitted {len(findings)} file(s)")
        manifest = {
            "format_version": FORMAT_VERSION,
            "script_version": SCRIPT_VERSION,
            "created_utc": utc_iso(time.time()),
            "requested_interval": {"start_utc": utc_iso(self.start), "end_utc": utc_iso(self.end), "hours": self.hours},
            "effective_available_interval": {"start_utc": utc_iso(self.availability_earliest) if self.availability_earliest else None, "end_utc": utc_iso(self.availability_latest) if self.availability_latest else None},
            "adaptive_step_seconds": self.step,
            "point_limit": MAX_TOTAL_POINTS,
            "fan_analysis": self.fan_analysis,
            "points_exported": self.total_points,
            "queries": self.query_log,
            "query_counts": self.query_counts,
            "commands": self.commands,
            "timeouts": {"prometheus_api_seconds": API_TIMEOUT, "command_default_seconds": COMMAND_TIMEOUT},
            "partial_errors": self.partial_errors,
            "warnings": self.warnings,
            "missing_tools": sorted(self.missing_tools),
            "data_omitted_for_security": self.omitted_security,
            "privacy_scan": {"high_confidence_findings": findings, "redaction_counts": self.sanitizer.counts},
            "exit_code": 1 if self.required_query_failures else 0,
        }
        self.safe_write_json(root / "manifest.json", manifest)
        self.write_checksums(root)
        for _ in range(3):
            manifest["files"] = self.file_inventory(root)
            self.safe_write_json(root / "manifest.json", manifest)
            self.write_checksums(root)
        return root, manifest["exit_code"]


def acquire_lock() -> tuple[int, Path]:
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
    if not runtime.is_dir() or runtime.is_symlink():
        runtime = Path("/tmp")
    lock_path = runtime / f"fedora-diagnostics-{os.getuid()}.lock"
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    os.fchmod(fd, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise CollectionError(f"another fedora-diagnostics process holds {lock_path}")
    os.ftruncate(fd, 0)
    os.write(fd, f"pid={os.getpid()}\n".encode())
    return fd, lock_path


def validate_output(requested: Path) -> tuple[Path, Path | None]:
    requested = requested.expanduser()
    exact_zip = requested if requested.suffix.lower() == ".zip" else None
    directory = requested.parent if exact_zip else requested
    if not directory.exists():
        parent = directory.parent
        if not parent.is_dir() or parent.is_symlink():
            raise CollectionError(f"unsafe or missing output parent: {parent}")
        directory.mkdir(mode=0o700)
    if not directory.is_dir() or directory.is_symlink():
        raise CollectionError(f"output is not a real directory: {directory}")
    resolved = directory.resolve()
    dangerous = {Path("/"), Path("/etc"), Path("/usr"), Path("/bin"), Path("/sbin"), Path("/proc"), Path("/sys"), Path("/dev"), Path("/run")}
    protected = dangerous - {Path("/")}
    if resolved in dangerous or any(parent in protected for parent in resolved.parents):
        raise CollectionError(f"refusing dangerous output directory: {resolved}")
    current = directory
    while current != current.parent:
        if current.is_symlink():
            raise CollectionError(f"refusing symlinked output path component: {current}")
        current = current.parent
    if not os.access(directory, os.W_OK | os.X_OK):
        raise CollectionError(f"output directory is not writable: {directory}")
    if exact_zip and (exact_zip.exists() or exact_zip.is_symlink()):
        raise CollectionError(f"output archive already exists: {exact_zip}")
    if shutil.disk_usage(directory).free < 100 * 1024 * 1024:
        raise CollectionError("less than 100 MiB free in output filesystem")
    return directory, exact_zip


def create_zip(root: Path, final_path: Path) -> None:
    partial = final_path.with_name(final_path.name + f".partial-{os.getpid()}")
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(partial, flags, 0o600)
    try:
        with os.fdopen(fd, "w+b", closefd=False) as handle:
            with zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                for path in sorted(root.parent.rglob("*")):
                    if path.is_symlink():
                        continue
                    archive.write(path, path.relative_to(root.parent))
            handle.flush()
            os.fsync(handle.fileno())
        os.close(fd)
        fd = -1
        with zipfile.ZipFile(partial, "r") as archive:
            if archive.testzip() is not None:
                raise CollectionError("ZIP CRC validation failed")
            roots = {name.split("/", 1)[0] for name in archive.namelist() if name}
            if roots != {root.name}:
                raise CollectionError(f"ZIP root validation failed: {sorted(roots)}")
        os.chmod(partial, 0o600)
        os.rename(partial, final_path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        partial.unlink(missing_ok=True)
        raise


def execute(
    hours: int,
    output: Path,
    queries_path: Path,
    quiet: bool = False,
    fan_analysis: bool = False,
    fan_queries_path: Path | None = None,
) -> tuple[Path, int]:
    lock_fd, _ = acquire_lock()
    previous_handlers: dict[int, Any] = {}
    def interrupt(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt(f"signal {signum}")
    for signum in (signal.SIGTERM, signal.SIGHUP):
        previous_handlers[signum] = signal.signal(signum, interrupt)
    try:
        directory, exact_zip = validate_output(output)
        end = time.time()
        start = end - hours * 3600
        timestamp = datetime.fromtimestamp(end).strftime("%Y%m%d-%H%M%S")
        root_name = f"fedora-diagnostics-{timestamp}"
        final_path = exact_zip or directory / f"{root_name}.zip"
        if final_path.exists() or final_path.is_symlink():
            raise CollectionError(f"output archive already exists: {final_path}")
        with tempfile.TemporaryDirectory(prefix=".fedora-diagnostics-", dir=directory) as temp:
            os.chmod(temp, 0o700)
            collector = DiagnosticsCollector(
                start,
                end,
                final_path,
                queries_path,
                quiet=quiet,
                fan_analysis=fan_analysis,
                fan_queries_path=fan_queries_path,
            )
            root, exit_code = collector.collect(Path(temp), root_name)
            collector.progress("creating and validating ZIP archive")
            create_zip(root, final_path)
        final_path.chmod(0o600)
        return final_path, exit_code
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
        os.close(lock_fd)
