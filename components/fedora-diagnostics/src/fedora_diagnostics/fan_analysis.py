from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _stats(values: list[float]) -> dict[str, float | int] | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return {
        "average": sum(values) / len(values),
        "maximum": max(values),
        "p95": ordered[index],
        "latest": values[-1],
        "samples": len(values),
    }


def _process_frequency(series: dict[str, list[dict[str, Any]]], query_ids: set[str]) -> list[dict[str, Any]]:
    observed: dict[str, set[float]] = defaultdict(set)
    peaks: dict[str, float] = defaultdict(float)
    timestamps: set[float] = set()
    for query_id in query_ids:
        for row in series.get(query_id, []):
            process = str(row["labels"].get("process", "unknown"))
            value = float(row["value"])
            timestamp = float(row["timestamp"])
            if value <= 0:
                continue
            observed[process].add(timestamp)
            peaks[process] = max(peaks[process], value)
            timestamps.add(timestamp)
    denominator = max(1, len(timestamps))
    return [
        {
            "process": process,
            "appearances": count,
            "observed_steps": denominator,
            "appearance_ratio": min(1.0, count / denominator),
            "peak_value": peaks[process],
        }
        for process, count in Counter({name: len(samples) for name, samples in observed.items()}).most_common(10)
    ]


def _timeline(series: list[dict[str, Any]]) -> dict[float, float]:
    grouped: dict[float, list[float]] = defaultdict(list)
    for row in series:
        grouped[round(float(row["timestamp"]), 3)].append(float(row["value"]))
    return {timestamp: sum(values) / len(values) for timestamp, values in grouped.items()}


def _correlation(left: list[dict[str, Any]], right: list[dict[str, Any]]) -> dict[str, Any] | None:
    left_values = _timeline(left)
    right_values = _timeline(right)
    common = sorted(set(left_values) & set(right_values))
    if len(common) < 5:
        return None
    xs = [left_values[item] for item in common]
    ys = [right_values[item] for item in common]
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    numerator = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    denominator = math.sqrt(sum((x - mean_x) ** 2 for x in xs) * sum((y - mean_y) ** 2 for y in ys))
    if denominator == 0:
        return None
    return {"pearson_r": numerator / denominator, "paired_samples": len(common), "interpretation": "temporal correlation only; not proof of causality"}


def _hot_slow_fan(
    cpu_rows: list[dict[str, Any]], fan_rows: list[dict[str, Any]]
) -> dict[str, Any] | None:
    cpu = _timeline(cpu_rows)
    fan = _timeline(fan_rows)
    candidates = [
        timestamp for timestamp in cpu.keys() & fan.keys()
        if cpu[timestamp] >= 90 and fan[timestamp] < 1000
    ]
    if not candidates:
        return None
    stopped_while_critical = [value for value in candidates if cpu[value] >= 95 and fan[value] == 0]
    timestamp = max(stopped_while_critical or candidates, key=lambda value: (cpu[value], -fan[value], value))
    return {
        "observation": "CPU at or above 90 C with ThinkPad fan below 1000 RPM",
        "severity": "critical" if stopped_while_critical else "warning",
        "paired_samples": len(candidates),
        "cpu_temperature_celsius": cpu[timestamp],
        "fan_rpm": fan[timestamp],
    }


def _fan_missing_at_end(item: dict[str, Any], step: int) -> bool:
    if item["status"] != "success":
        return False
    start_ms = round(float(item["params"]["start"]) * 1000)
    end_ms = round(float(item["params"]["end"]) * 1000)
    step_ms = step * 1000
    last_step_ms = end_ms - (end_ms - start_ms) % step_ms
    return all(
        round(float(series["values"][-1][0]) * 1000) < last_step_ms
        for series in item["response"]["result"] if series["values"]
    )


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        return f"UNAVAILABLE: {exc}"


def _governor_report() -> tuple[str, dict[str, Any]]:
    entries: list[str] = []
    facts: dict[str, set[str]] = {"drivers": set(), "governors": set(), "epp": set(), "boost": set()}
    for policy in sorted(Path("/sys/devices/system/cpu/cpufreq").glob("policy*")):
        values = {
            "driver": _read(policy / "scaling_driver"),
            "governor": _read(policy / "scaling_governor"),
            "epp": _read(policy / "energy_performance_preference"),
            "boost": _read(policy / "boost"),
            "minimum_khz": _read(policy / "scaling_min_freq"),
            "maximum_khz": _read(policy / "scaling_max_freq"),
        }
        facts["drivers"].add(values["driver"])
        facts["governors"].add(values["governor"])
        facts["epp"].add(values["epp"])
        facts["boost"].add(values["boost"])
        entries.append(policy.name + " " + " ".join(f"{key}={value}" for key, value in values.items()))
    return "\n".join(entries) + "\n", {key: sorted(value) for key, value in facts.items()}


def _sensor_inventory(collector: Any) -> str:
    lines = ["===== lm_sensors =====", collector.run(["sensors"], timeout=10, optional=True).rstrip(), "", "===== sysfs inventory ====="]
    for hwmon in sorted(Path("/sys/class/hwmon").glob("hwmon*")):
        name = _read(hwmon / "name")
        attributes = sorted(
            item.name for item in hwmon.iterdir()
            if item.name.startswith(("temp", "fan", "pwm", "power", "energy", "freq"))
        )
        lines.append(f"{hwmon.name} name={name} attributes={','.join(attributes) or 'none'}")
    return "\n".join(lines) + "\n"


def collect_fan_analysis(collector: Any, root: Path, queries_path: Path) -> None:
    collector.progress("exporting bounded fan and power analysis")
    output = root / "fan-diagnostics"
    items = collector.export_query_set(queries_path, output, "raw_queries.json")
    governor_text, governor_facts = _governor_report()
    collector.safe_write_text(output / "cpu_governor.txt", governor_text)
    power_profile = (
        f"platform_profile={_read(Path('/sys/firmware/acpi/platform_profile'))}\n"
        f"platform_profile_choices={_read(Path('/sys/firmware/acpi/platform_profile_choices'))}\n\n"
        + collector.command_report([("TuneD active profile", ["tuned-adm", "active"], 10, True)])
    )
    collector.safe_write_text(output / "power_profile.txt", power_profile)
    collector.safe_write_text(output / "sensors_inventory.txt", _sensor_inventory(collector))

    missing = [
        {
            "query_id": item["id"],
            "category": item["category"],
            "status": item["status"],
            "reason": item.get("error") or "no samples in requested interval",
        }
        for item in items if item.get("status") != "success"
    ]
    if any(item["id"] == "fan_rpm_max" and _fan_missing_at_end(item, collector.step) for item in items):
        missing.append({
            "query_id": "fan_rpm_max",
            "category": "fan_speed",
            "status": "missing_at_end",
            "reason": "ThinkPad tachometer provided earlier samples but none at the last evaluation",
        })
    fan_rows = collector.series_values.get("fan_rpm_max", [])
    if not list(Path("/sys/devices/system/cpu").glob("cpu*/thermal_throttle/*_throttle_count")):
        missing.append({"metric": "CPU core/package thermal throttle counters", "status": "unsupported", "reason": "kernel exposes no thermal_throttle counter for this AMD CPU"})
    if not Path("/sys/kernel/debug/wakeup_sources").is_file():
        missing.append({"metric": "per-device wakeup sources", "status": "unsupported", "reason": "no stable non-invasive sysfs source is available"})

    stats = {query_id: _stats(values) for query_id, values in collector.sample_values.items() if query_id.startswith("fan_")}
    cpu_temp = stats.get("fan_cpu_temperature_celsius")
    gpu_temp = stats.get("fan_gpu_temperature_celsius")
    cpu_frequency = stats.get("fan_cpu_frequency_average_hz")
    cpu_frequency_max = stats.get("fan_cpu_frequency_max_hz")
    high_frequency = stats.get("fan_cpu_high_frequency_ratio")
    cpu_power = stats.get("fan_cpu_package_power_watt")
    apu_power = stats.get("fan_apu_ppt_watt")
    gpu_busy = stats.get("fan_gpu_busy_percent")
    fan_rpm = stats.get("fan_rpm_max")
    interrupts = stats.get("fan_interrupts_per_second")
    context_switches = stats.get("fan_context_switches_per_second")
    softirqs = stats.get("fan_softirq_per_second")
    anomalies: list[dict[str, Any]] = []
    checks = (
        (cpu_temp, "maximum", 85, "CPU temperature reached at least 85 C"),
        (cpu_power, "average", 15, "average CPU package power exceeded 15 W"),
        (high_frequency, "average", 0.25, "more than 25% of CPU policies were above 80% of maximum frequency on average"),
        (gpu_busy, "average", 50, "average GPU busy exceeded 50%"),
    )
    for measurement, key, threshold, description in checks:
        if measurement and float(measurement[key]) >= threshold:
            anomalies.append({"observation": description, "value": measurement[key], "threshold": threshold})

    hot_slow_fan = _hot_slow_fan(
        collector.series_values.get("fan_cpu_temperature_celsius", []), fan_rows
    )
    if hot_slow_fan:
        anomalies.append(hot_slow_fan)

    correlations: dict[str, Any] = {}
    pairs = (
        ("cpu_percent_vs_cpu_temperature", "fan_cpu_total_percent", "fan_cpu_temperature_celsius"),
        ("cpu_power_vs_cpu_temperature", "fan_cpu_package_power_watt", "fan_cpu_temperature_celsius"),
        ("gpu_busy_vs_gpu_temperature", "fan_gpu_busy_percent", "fan_gpu_temperature_celsius"),
        ("cpu_temperature_vs_fan_rpm", "fan_cpu_temperature_celsius", "fan_rpm_max"),
    )
    for name, left, right in pairs:
        result = _correlation(collector.series_values.get(left, []), collector.series_values.get(right, []))
        if result:
            correlations[name] = result

    overview = {
        "status": "complete_with_missing_metrics" if missing else "complete",
        "period": {
            "start_utc": datetime.fromtimestamp(collector.start, timezone.utc).isoformat().replace("+00:00", "Z"),
            "end_utc": datetime.fromtimestamp(collector.end, timezone.utc).isoformat().replace("+00:00", "Z"),
            "step_seconds": collector.step,
        },
        "cpu_temperature_celsius": cpu_temp,
        "gpu_temperature_celsius": gpu_temp,
        "cpu_frequency_hertz": {"average_series": cpu_frequency, "maximum_series": cpu_frequency_max},
        "high_frequency_core_ratio": high_frequency,
        "cpu_package_power_watt": cpu_power,
        "apu_ppt_watt_not_gpu_only": apu_power,
        "battery_power_watt": stats.get("fan_battery_power_watt"),
        "gpu_busy_percent": gpu_busy,
        "fan_rpm": fan_rpm,
        "interrupts_per_second": interrupts,
        "softirqs_per_second": stats.get("fan_softirqs_total_per_second") or softirqs,
        "context_switches_per_second": context_switches,
        "thermal_throttling": {
            "counter": stats.get("fan_cpu_thermal_throttle_total"),
            "processor_cooling_state": stats.get("fan_processor_cooling_state"),
        },
        "cpu_policy": governor_facts,
        "power_profile": _read(Path("/sys/firmware/acpi/platform_profile")),
        "top_cpu_processes": _process_frequency(collector.series_values, {"fan_top_cpu_process_percent"}),
        "top_io_processes": _process_frequency(collector.series_values, {"fan_top_process_read_bytes_per_second", "fan_top_process_write_bytes_per_second"}),
        "anomalous_period_indicators": anomalies,
        "temporal_correlations": correlations,
        "missing_metrics_count": len(missing),
        "interpretation_guardrail": "Correlations and threshold observations are diagnostic evidence, not proof of causality.",
    }
    collector.safe_write_json(output / "missing_metrics.json", missing)
    collector.safe_write_json(output / "overview.json", overview)
