from __future__ import annotations

import argparse
import fcntl
import glob
import json
import os
import re
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any


TOP_PROCESS_LIMIT = 10
PROCESS_NAME = re.compile(r"[^A-Za-z0-9_.:+@-]")


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _name(value: str) -> str:
    cleaned = PROCESS_NAME.sub("_", value.strip())[:48]
    return cleaned or "unknown"


class Reader:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def text(self, path: Path) -> str | None:
        try:
            return path.read_text(encoding="utf-8", errors="replace").strip()
        except FileNotFoundError:
            return None
        except OSError as exc:
            self.errors.append(f"{path}: {exc.strerror or exc}")
            return None

    def number(self, path: Path, scale: float = 1.0) -> float | None:
        value = self.text(path)
        if value is None:
            return None
        try:
            return float(value) / scale
        except ValueError:
            self.errors.append(f"{path}: non-numeric value")
            return None


class Metrics:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.declared: set[str] = set()

    def add(self, name: str, value: float, help_text: str, metric_type: str = "gauge", **labels: str) -> None:
        if name not in self.declared:
            self.lines.extend((f"# HELP {name} {help_text}", f"# TYPE {name} {metric_type}"))
            self.declared.add(name)
        suffix = ""
        if labels:
            suffix = "{" + ",".join(f'{key}="{_escape(str(val))}"' for key, val in sorted(labels.items())) + "}"
        self.lines.append(f"{name}{suffix} {float(value):.12g}")

    def render(self) -> str:
        return "\n".join(self.lines) + "\n"


def _hwmon(reader: Reader) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for item in sorted(Path("/sys/class/hwmon").glob("hwmon*")):
        name = reader.text(item / "name")
        if name:
            result[name] = item
    return result


def _cpu_policy_metrics(reader: Reader, metrics: Metrics) -> None:
    groups: dict[tuple[str, str, str, str], int] = defaultdict(int)
    for policy in sorted(Path("/sys/devices/system/cpu/cpufreq").glob("policy*")):
        driver = reader.text(policy / "scaling_driver") or "unavailable"
        governor = reader.text(policy / "scaling_governor") or "unavailable"
        epp = reader.text(policy / "energy_performance_preference") or "unavailable"
        boost = reader.text(policy / "boost") or reader.text(Path("/sys/devices/system/cpu/cpufreq/boost")) or "unavailable"
        groups[(driver, governor, epp, boost)] += 1
    for (driver, governor, epp, boost), count in sorted(groups.items()):
        metrics.add(
            "fedora_diag_cpu_policy_info", count,
            "Number of CPU policies sharing driver, governor, EPP, and boost state.",
            driver=_name(driver), governor=_name(governor), epp=_name(epp), boost=_name(boost),
        )


def _cpu_idle_metrics(reader: Reader, metrics: Metrics) -> None:
    totals: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0])
    for state in sorted(Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpuidle/state*")):
        name = reader.text(state / "name")
        idle_time = reader.number(state / "time", 1_000_000.0)
        usage = reader.number(state / "usage")
        if name and idle_time is not None and usage is not None:
            totals[_name(name)][0] += idle_time
            totals[_name(name)][1] += usage
    for state, (idle_time, usage) in sorted(totals.items()):
        metrics.add("fedora_diag_cpu_idle_time_seconds_total", idle_time, "Aggregated CPU idle-state residency.", "counter", state=state)
        metrics.add("fedora_diag_cpu_idle_transitions_total", usage, "Aggregated CPU idle-state entries.", "counter", state=state)


def _rapl_metrics(reader: Reader, metrics: Metrics) -> None:
    for zone in sorted(Path("/sys/class/powercap").glob("intel-rapl:*")):
        if zone.name.count(":") > 2:
            continue
        energy = reader.number(zone / "energy_uj", 1_000_000.0)
        name = reader.text(zone / "name")
        if energy is not None and name:
            metrics.add("fedora_diag_cpu_energy_joules_total", energy, "AMD RAPL-compatible cumulative energy counter.", "counter", zone=_name(name))


def _gpu_metrics(reader: Reader, metrics: Metrics) -> None:
    for card in sorted(Path("/sys/class/drm").glob("card[0-9]*")):
        device = card / "device"
        if reader.text(device / "vendor") != "0x1002":
            continue
        label = card.name
        values = {
            "fedora_diag_gpu_busy_percent": ("gpu_busy_percent", 1.0, "AMD GPU busy percentage."),
            "fedora_diag_gpu_vram_used_bytes": ("mem_info_vram_used", 1.0, "AMD GPU visible VRAM currently used."),
            "fedora_diag_gpu_vram_total_bytes": ("mem_info_vram_total", 1.0, "AMD GPU visible VRAM total."),
        }
        for metric, (filename, scale, help_text) in values.items():
            value = reader.number(device / filename, scale)
            if value is not None:
                metrics.add(metric, value, help_text, card=label)
        for filename, metric in (("pp_dpm_sclk", "fedora_diag_gpu_sclk_hertz"), ("pp_dpm_mclk", "fedora_diag_gpu_mclk_hertz")):
            text = reader.text(device / filename)
            if text:
                match = re.search(r"(?m)^\s*\d+:\s*(\d+)Mhz\s*\*", text)
                if match:
                    metrics.add(metric, float(match.group(1)) * 1_000_000, "Current AMD GPU DPM clock selected by the kernel.", card=label)
        runtime = reader.text(device / "power/runtime_status") or "unavailable"
        dpm = reader.text(device / "power_dpm_state") or "unavailable"
        force = reader.text(device / "power_dpm_force_performance_level") or "unavailable"
        metrics.add("fedora_diag_gpu_power_state_info", 1, "AMD GPU runtime and DPM state.", card=label, runtime=_name(runtime), dpm=_name(dpm), force_level=_name(force))


def _profile_metrics(reader: Reader, metrics: Metrics) -> None:
    platform = reader.text(Path("/sys/firmware/acpi/platform_profile")) or "unavailable"
    tuned = reader.text(Path("/etc/tuned/active_profile")) or reader.text(Path("/run/tuned/active_profile")) or "unavailable"
    metrics.add("fedora_diag_power_profile_info", 1, "Current platform and TuneD power profiles.", platform_profile=_name(platform), tuned_profile=_name(tuned))


def _softirq_metrics(reader: Reader, metrics: Metrics) -> None:
    text = reader.text(Path("/proc/softirqs"))
    if not text:
        return
    for line in text.splitlines():
        if ":" not in line:
            continue
        category, raw = line.split(":", 1)
        try:
            total = sum(int(value) for value in raw.split())
        except ValueError:
            continue
        metrics.add("fedora_diag_softirqs_total", total, "Cumulative soft IRQ count by kernel category.", "counter", category=_name(category))


def _interrupt_metrics(reader: Reader, metrics: Metrics) -> None:
    text = reader.text(Path("/proc/interrupts"))
    if not text:
        return
    totals: dict[str, int] = defaultdict(int)
    for line in text.splitlines()[1:]:
        if ":" not in line:
            continue
        _, raw = line.split(":", 1)
        fields = raw.split()
        index = 0
        total = 0
        while index < len(fields) and fields[index].isdigit():
            total += int(fields[index])
            index += 1
        if index >= len(fields):
            continue
        source = _name(fields[-1])
        totals[source] += total
    for source, total in sorted(totals.items(), key=lambda item: (-item[1], item[0]))[:64]:
        metrics.add("fedora_diag_interrupt_source_total", total, "Cumulative hardware interrupt count grouped by bounded source name.", "counter", source=source)


def _process_snapshot(reader: Reader) -> dict[str, list[Any]]:
    result: dict[str, list[Any]] = {}
    page_size = os.sysconf("SC_PAGE_SIZE")
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        try:
            raw = Path(entry.path, "stat").read_text(encoding="utf-8", errors="replace")
            end = raw.rfind(")")
            fields = raw[end + 2:].split()
            comm = _name(raw[raw.find("(") + 1:end])
            ticks = int(fields[11]) + int(fields[12])
            threads = int(fields[17])
            rss = int(fields[21]) * page_size
            read_bytes = write_bytes = 0
            try:
                for line in Path(entry.path, "io").read_text().splitlines():
                    if line.startswith("read_bytes:"):
                        read_bytes = int(line.split()[1])
                    elif line.startswith("write_bytes:"):
                        write_bytes = int(line.split()[1])
            except (FileNotFoundError, ProcessLookupError):
                continue
            result[entry.name] = [comm, ticks, read_bytes, write_bytes, rss, threads]
        except (FileNotFoundError, ProcessLookupError):
            continue
        except (OSError, ValueError, IndexError) as exc:
            reader.errors.append(f"/proc/{entry.name}: {exc}")
    return result


def _process_metrics(reader: Reader, metrics: Metrics, previous: dict[str, Any], now: float) -> dict[str, Any]:
    current = _process_snapshot(reader)
    elapsed = now - float(previous.get("timestamp", 0) or 0)
    old = previous.get("processes", {}) if isinstance(previous.get("processes"), dict) else {}
    aggregate: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
    clock_ticks = os.sysconf("SC_CLK_TCK")
    for pid, row in current.items():
        group = aggregate[row[0]]
        group[3] += row[4]
        group[4] += row[5]
        group[5] += 1
        prior = old.get(pid)
        if elapsed > 0 and prior and prior[0] == row[0]:
            group[0] += max(0, row[1] - prior[1]) / clock_ticks / elapsed * 100.0
            group[1] += max(0, row[2] - prior[2]) / elapsed
            group[2] += max(0, row[3] - prior[3]) / elapsed
    definitions = (
        (0, "fedora_diag_process_cpu_percent", "Aggregated process CPU use as percent of one logical CPU."),
        (1, "fedora_diag_process_read_bytes_per_second", "Aggregated process physical read throughput."),
        (2, "fedora_diag_process_write_bytes_per_second", "Aggregated process physical write throughput."),
    )
    if elapsed > 0 and old:
        for index, metric, help_text in definitions:
            ranked = [item for item in aggregate.items() if item[1][index] > 0]
            for process, values in sorted(ranked, key=lambda item: (-item[1][index], item[0]))[:TOP_PROCESS_LIMIT]:
                metrics.add(metric, values[index], help_text, process=process)
    for process, values in sorted(aggregate.items(), key=lambda item: (-item[1][3], item[0]))[:TOP_PROCESS_LIMIT]:
        metrics.add("fedora_diag_process_resident_memory_bytes", values[3], "Aggregated resident memory for top process names.", process=process)
    for process, values in sorted(aggregate.items(), key=lambda item: (-item[1][4], item[0]))[:TOP_PROCESS_LIMIT]:
        metrics.add("fedora_diag_process_threads", values[4], "Aggregated thread count for top process names.", process=process)
    return {"timestamp": now, "processes": current}


def _load_state(path: Path) -> dict[str, Any]:
    try:
        if path.is_symlink():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return {}


def _atomic_write(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise RuntimeError(f"refusing symlink output: {path}")
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        Path(temporary).unlink(missing_ok=True)
        raise


def collect_once(output: Path, state_path: Path, lock_path: Path) -> dict[str, Any]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        raise RuntimeError("collector already running")
    started = time.monotonic()
    try:
        reader = Reader()
        metrics = Metrics()
        now = time.time()
        previous = _load_state(state_path)
        _cpu_policy_metrics(reader, metrics)
        _cpu_idle_metrics(reader, metrics)
        _rapl_metrics(reader, metrics)
        _gpu_metrics(reader, metrics)
        _profile_metrics(reader, metrics)
        _softirq_metrics(reader, metrics)
        _interrupt_metrics(reader, metrics)
        state = _process_metrics(reader, metrics, previous, now)
        metrics.add("fedora_diag_telemetry_collection_errors", len(reader.errors), "Number of non-fatal read errors in the latest collector run.")
        metrics.add("fedora_diag_telemetry_last_success_unixtime", now, "Unix time of the latest completed collector run.")
        metrics.add("fedora_diag_telemetry_collection_duration_seconds", time.monotonic() - started, "Duration of the latest collector run.")
        _atomic_write(output, metrics.render(), 0o644)
        _atomic_write(state_path, json.dumps(state, separators=(",", ":")) + "\n", 0o600)
        return {"metrics": len(metrics.lines), "errors": reader.errors, "duration_seconds": time.monotonic() - started}
    finally:
        os.close(lock_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect bounded fan and power telemetry for Node Exporter textfile collector.")
    parser.add_argument("--output", type=Path, default=Path("/var/lib/prometheus/node-exporter/fedora_diagnostics.prom"))
    parser.add_argument("--state", type=Path, default=Path("/var/lib/fedora-diagnostics/telemetry-state.json"))
    parser.add_argument("--lock", type=Path, default=Path("/run/fedora-diagnostics-telemetry/collector.lock"))
    args = parser.parse_args(argv)
    try:
        result = collect_once(args.output, args.state, args.lock)
    except Exception as exc:
        print(f"fedora-diagnostics telemetry: {exc}", file=sys.stderr)
        return 1
    if result["errors"]:
        print(f"fedora-diagnostics telemetry: completed with {len(result['errors'])} non-fatal read errors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
