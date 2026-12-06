"""Threshold evaluation with persisted duration, hysteresis, and recovery state."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from fedora_system_monitor.capsules.capacity_policy import disk_capacity_level


StateGetter = Callable[[str, Any], Any]
StateSetter = Callable[[str, Any], None]


@dataclass(frozen=True)
class AlertSignal:
    key: str
    category: str
    name: str
    severity: str
    active: bool
    message: str
    source: str
    device_id: str = ""
    details: dict[str, Any] | None = None
    occurred_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _nested(config: dict[str, Any], path: str, default: Any) -> Any:
    value: Any = config
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return default
        value = value[part]
    return value


def _now(now: datetime | None) -> datetime:
    current = now or datetime.now(timezone.utc)
    return current if current.tzinfo else current.replace(tzinfo=timezone.utc)


def _severity_rank(value: str) -> int:
    return {"info": 0, "warning": 1, "critical": 2, "emergency": 3}.get(value, 0)


def _disk_level(metric: dict[str, Any], active_level: str, config: dict[str, Any]) -> tuple[str, int]:
    free_percent = float(metric["value"])
    details = metric.get("details") or {}
    total = float(details.get("total_bytes") or 0)
    free = float(details.get("free_bytes") or 0)
    level, _policy = disk_capacity_level(
        config,
        free_percent,
        free,
        total,
        filesystem_id=str(details.get("filesystem_id") or ""),
        active_level=active_level,
    )
    return level, 0


def _inode_level(value: float, active_level: str, config: dict[str, Any]) -> tuple[str, int]:
    warning = float(_nested(config, "thresholds.inode.warning_free_percent", 15))
    critical = float(_nested(config, "thresholds.inode.critical_free_percent", 5))
    hysteresis = float(_nested(config, "thresholds.inode.recovery_hysteresis_percent", 2))
    if active_level == "critical":
        critical += hysteresis
    if active_level == "warning":
        warning += hysteresis
    if value < critical:
        return "critical", 0
    if value < warning:
        return "warning", 0
    return "", 0


def _high_level(
    value: float,
    active_level: str,
    warning: float,
    critical: float,
    hysteresis: float,
    warning_duration: int = 0,
) -> tuple[str, int]:
    if active_level == "critical":
        critical -= hysteresis
    if active_level == "warning":
        warning -= hysteresis
    if value > critical:
        return "critical", 0
    if value > warning:
        return "warning", warning_duration
    return "", 0


def _metric_condition(metric: dict[str, Any], active_level: str, config: dict[str, Any]) -> tuple[str, int, str] | None:
    name = str(metric.get("name", ""))
    value = float(metric.get("value") or 0)
    if name == "filesystem.free_percent":
        level, duration = _disk_level(metric, active_level, config)
        return level, duration, f"filesystem free space is {value:.1f}%"
    if name == "filesystem.inode_free_percent":
        level, duration = _inode_level(value, active_level, config)
        return level, duration, f"filesystem free inodes are {value:.1f}%"
    if name == "memory.used_percent":
        level, duration = _high_level(
            value,
            active_level,
            float(_nested(config, "thresholds.memory.ram_warning_percent", 90)),
            float(_nested(config, "thresholds.memory.ram_critical_percent", 95)),
            float(_nested(config, "thresholds.memory.recovery_hysteresis_percent", 5)),
            int(_nested(config, "thresholds.memory.ram_warning_duration_seconds", 300)),
        )
        return level, duration, f"RAM use is {value:.1f}%"
    if name == "swap.used_percent":
        return "", 0, f"swap use is informational at {value:.1f}%"
    if name == "memory.pressure_level":
        details = metric.get("details") or {}
        if value >= 1:
            level = "critical" if value >= 2 else "elevated"
            available_gib = float(details.get("available_bytes") or 0) / 1024**3
            swap_percent = float(details.get("swap_used_percent") or 0)
            psi_some = float(details.get("psi_some_avg10_percent") or 0)
            psi_full = float(details.get("psi_full_avg10_percent") or 0)
            message = (
                f"OOM risk {level}: MemAvailable {available_gib:.2f} GiB, "
                f"swap {swap_percent:.1f}%, PSI some/full {psi_some:.1f}/{psi_full:.1f}%"
            )
            processes = details.get("top_memory_processes") or []
            if isinstance(processes, list):
                top = []
                for process in processes[:3]:
                    if not isinstance(process, dict):
                        continue
                    executable = str(process.get("executable") or "?")
                    memory_percent = float(process.get("memory_percent") or 0)
                    top.append(f"{executable} {memory_percent:.1f}%")
                if top:
                    message += "; top RAM " + ", ".join(top)
            return ("critical" if value >= 2 else "warning"), 0, message
        return "", 0, "OOM risk recovered"
    if name in {"temperature.cpu_c", "temperature.nvme_c"}:
        kind = "nvme" if name.endswith("nvme_c") else "cpu"
        level, duration = _high_level(
            value,
            active_level,
            float(_nested(config, f"thresholds.temperature.{kind}_warning_c", 70 if kind == "nvme" else 90)),
            float(_nested(config, f"thresholds.temperature.{kind}_critical_c", 80 if kind == "nvme" else 95)),
            float(_nested(config, "thresholds.temperature.recovery_hysteresis_c", 5)),
            int(_nested(config, f"thresholds.temperature.{kind}_warning_duration_seconds", 300)),
        )
        return level, duration, f"{kind.upper()} temperature is {value:.1f} C"
    if name == "fan.rpm":
        details = metric.get("details") or {}
        if not details.get("observed_rotating"):
            return None
        if not details.get("sensor_available"):
            return "warning", 180, "previously rotating fan tachometer is unavailable"
        cpu = details.get("cpu_temperature_c")
        if cpu is None:
            return None  # no evidence of thermal demand; do not clear a stall
        warning = float(_nested(config, "thresholds.temperature.cpu_warning_c", 90))
        critical = float(_nested(config, "thresholds.temperature.cpu_critical_c", 95))
        hysteresis = float(_nested(config, "thresholds.temperature.recovery_hysteresis_c", 5))
        if active_level == "critical" and value == 0 and cpu >= critical - hysteresis:
            return "critical", 120, f"fan stopped at CPU {cpu:.1f} C"
        if value == 0 and cpu >= critical:
            return "critical", 120, f"fan stopped at CPU {cpu:.1f} C"
        if value < (600 if active_level else 500) and cpu >= warning - (hysteresis if active_level else 0):
            return "warning", 180, f"fan unusually slow ({value:g} RPM) at CPU {cpu:.1f} C"
        return "", 0, "fan cooling condition recovered"
    if name == "sensor.alarm":
        return ("warning", 0, "hardware sensor alarm is asserted") if value > 0 else (
            "",
            0,
            "hardware sensor alarm recovered",
        )
    if name == "network.internet_reachable":
        return ("", 0, "Internet connectivity recovered") if value else (
            "warning",
            int(_nested(config, "thresholds.network.internet_down_duration_seconds", 180)),
            "Internet is not reachable",
        )
    if name == "wifi.connected":
        return ("", 0, "Wi-Fi connectivity recovered") if value else (
            "warning",
            int(_nested(config, "thresholds.network.wifi_down_duration_seconds", 120)),
            "Wi-Fi is disconnected",
        )
    if name == "network.gateway_reachable":
        connected = bool((metric.get("details") or {}).get("wifi_connected", True))
        if value or not connected:
            return "", 0, "gateway connectivity recovered"
        return "warning", 0, "gateway is unreachable while Wi-Fi is connected"
    if name == "service.active":
        details = metric.get("details") or {}
        failed = details.get("active_state") == "failed" or details.get("result") == "failed"
        if details.get("running_oneshot") and not failed:
            return None
        importance = details.get("importance", "secondary")
        if value:
            return "", 0, "service recovered"
        if importance == "essential":
            return "critical", 0, "essential systemd service is inactive"
        if failed:
            return "warning", 0, "systemd service is failed"
        return "", 0, "optional systemd service is inactive"
    if name == "smart.health":
        return ("", 0, "SMART health recovered") if value else ("critical", 0, "SMART health check failed")
    if name in {"smart.pending_sectors", "smart.offline_uncorrectable", "smart.reported_uncorrectable", "nvme_media_errors", "nvme_critical_warning", "smart.self_test_failures"}:
        return ("critical", 0, f"{name} is {value:g}") if value > 0 else ("", 0, f"{name} recovered")
    if name in {"smart.reallocated_sectors", "smart.interface_crc_errors"}:
        return ("warning", 0, f"{name} is {value:g}") if value > 0 else ("", 0, f"{name} recovered")
    if name == "nvme_available_spare_percent":
        return ("critical", 0, f"NVMe available spare is {value:.1f}%") if value < 10 else ("", 0, "NVMe available spare recovered")
    if name == "nvme_percent_used":
        return ("warning", 0, f"NVMe endurance used is {value:.1f}%") if value >= 100 else ("", 0, "NVMe endurance is within specification")
    if name == "battery_health_percent":
        critical = float(_nested(config, "thresholds.battery.health_critical_percent", 50))
        warning = float(_nested(config, "thresholds.battery.health_warning_percent", 70))
        hysteresis = float(_nested(config, "thresholds.battery.recovery_hysteresis_percent", 5))
        if active_level == "critical":
            critical += hysteresis
        if active_level == "warning":
            warning += hysteresis
        if value < critical:
            return "critical", 0, f"battery health is {value:.1f}%"
        if value < warning:
            return "warning", 0, f"battery health is {value:.1f}%"
        return "", 0, "battery health recovered"
    if name == "battery_temperature_c":
        if value >= 60:
            return "critical", 0, f"battery temperature is {value:.1f} C"
        if value >= 50:
            return "warning", 0, f"battery temperature is {value:.1f} C"
        return "", 0, "battery temperature recovered"
    if name.startswith("btrfs.") and name.endswith(("_errors", "_errs")):
        return ("critical", 0, f"{name} is {value:g}") if value > 0 else ("", 0, f"{name} recovered")
    if name == "filesystem.read_only":
        unexpected = bool(value) and not (metric.get("details") or {}).get("expected_read_only")
        return ("critical", 0, "filesystem is unexpectedly read-only") if unexpected else (
            "",
            0,
            "filesystem is writable or intentionally read-only",
        )
    if name == "expected_device_mounted":
        required = bool((metric.get("details") or {}).get("required", True))
        if required and not value:
            return "warning", 0, "required storage device is absent or not mounted"
        return "", 0, "required storage device is mounted"
    return None


def evaluate_metric_alerts(
    metrics: Iterable[dict[str, Any]],
    config: dict[str, Any],
    get_state: StateGetter,
    set_state: StateSetter,
    *,
    now: datetime | None = None,
) -> list[AlertSignal]:
    """Evaluate current metrics and return active/recovery signals."""
    current = _now(now)
    output: list[AlertSignal] = []
    for metric in metrics:
        name = str(metric.get("name", ""))
        device_id = str(metric.get("device_id") or "host")
        key = f"{name}:{device_id}"
        if name.startswith("service.resource.") and metric.get("source") == "unit_resource_scanner":
            details = dict(metric["details"], value=metric["value"], unit=metric["unit"])
            message = f"{device_id} {name.split('.')[-1]}={metric['value']:g} (limit {details['limit']:g})"
            output.append(AlertSignal(key=key, category="service", name=name, severity="warning",
                                      active=details["active"], message=message, source=metric["source"],
                                      device_id=device_id, details=details))
            continue
        state_key = f"alert-condition:{key}"
        state = get_state(state_key, {}) or {}
        active_level = str(state.get("active_level") or "")
        condition = _metric_condition(metric, active_level, config)
        if name == "fan.rpm" and (metric.get("details") or {}).get("observed_rotating"):
            # A suspend, reboot, skipped minute or change from missing to slow
            # must not turn a single observation into a sustained failure.
            details = metric["details"]
            kind = "available" if details.get("sensor_available") else "missing"
            try:
                gap = (current - datetime.fromisoformat(state.get("fan_last_sample", ""))).total_seconds()
            except (TypeError, ValueError):
                gap = -1
            if (not 0 <= gap <= 150 or state.get("fan_boot_id") != details.get("boot_id")
                    or state.get("fan_kind") != kind or condition is None):
                state.pop("breach_since", None)
                state.pop("breach_level", None)
            state.update(fan_last_sample=current.isoformat(), fan_boot_id=details.get("boot_id"), fan_kind=kind)
            if condition is None:
                set_state(state_key, state)
        if condition is None:
            continue
        desired, duration, message = condition
        if desired:
            since_text = state.get("breach_since")
            if state.get("breach_level") != desired or not since_text:
                since_text = current.isoformat()
            try:
                since = datetime.fromisoformat(str(since_text))
            except ValueError:
                since = current
            if since.tzinfo is None:
                since = since.replace(tzinfo=timezone.utc)
            state.update({"breach_since": since.isoformat(), "breach_level": desired, "recovery_samples": 0})
            if (current - since).total_seconds() >= duration:
                output.append(
                    AlertSignal(
                        key=key,
                        category=str(metric.get("category") or "system"),
                        name=name,
                        severity=desired,
                        active=True,
                        message=message,
                        source=str(metric.get("source") or "collector"),
                        device_id=device_id,
                        details={**dict(metric.get("details") or {}), "value": metric.get("value"), "unit": metric.get("unit")},
                    )
                )
                state["active_level"] = desired
        else:
            state.pop("breach_since", None)
            state.pop("breach_level", None)
            if active_level:
                samples = int(state.get("recovery_samples") or 0) + 1
                state["recovery_samples"] = samples
                required = int(_nested(config, "thresholds.network.recovery_samples", 2)) if name.startswith(("network.", "wifi.")) else 1
                if samples >= required:
                    output.append(
                        AlertSignal(
                            key=key,
                            category=str(metric.get("category") or "system"),
                            name=name,
                            severity=active_level,
                            active=False,
                            message=message,
                            source=str(metric.get("source") or "collector"),
                            device_id=device_id,
                            details={**dict(metric.get("details") or {}), "value": metric.get("value"), "unit": metric.get("unit")},
                        )
                    )
                    state["active_level"] = ""
                    state["recovery_samples"] = 0
        set_state(state_key, state)
    return output


def storage_alert_ignored(category: str, details: dict[str, Any], config: dict[str, Any]) -> bool:
    """Exclude only alerts attributable to an explicitly configured mount point."""
    if category not in {"hardware", "storage", "filesystem"}:
        return False
    mount_point = details.get("mount_point")
    return bool(mount_point and mount_point in config.get("storage", {}).get("ignore_alert_mountpoints", []))


def evaluate_event_alerts(events: Iterable[dict[str, Any]]) -> list[AlertSignal]:
    """Turn critical point events into deduplicated active alerts."""
    alert_names = {
        "oom_killer",
        "kernel_panic",
        "kernel_oops",
        "io_error",
        "filesystem_read_only",
        "smart_failed",
        "smartd_smart_alert",
        "service_failed",
        "unsafe_removal",
        "temperature_critical",
        "restart_loop",
        "package_transaction_incomplete",
        "dnf_transaction_failed",
        "mount_failed",
        "update_failed",
        "software_update_failed",
        "unsafe_device_removal",
        "disk_io_error",
        "device_mount_failed",
        "device_unmount_failed",
    }
    signals: list[AlertSignal] = []
    for event in events:
        name = str(event.get("name") or "")
        severity = str(event.get("severity") or "info")
        if name not in alert_names and severity not in {"critical", "emergency"}:
            continue
        device_id = str(event.get("device_id") or "host")
        service_device = device_id.removeprefix("systemd-unit:")
        key = {
            "service_failed": f"service.active:{device_id}",
            "systemd_unit_failed": f"service.active:{service_device}",
            "filesystem_read_only": f"filesystem.read_only:{device_id}",
            "smart_failed": f"smart.health:{device_id}",
        }.get(name, f"event:{name}:{device_id}")
        signals.append(
            AlertSignal(
                key=key,
                category=str(event.get("category") or "system"),
                name=name,
                severity=severity,
                active=True,
                message=str(event.get("message") or name.replace("_", " ")),
                source=str(event.get("source") or "event"),
                device_id=device_id,
                details=event.get("details") or {},
                occurred_at=str(event.get("timestamp_utc") or "") or None,
            )
        )
    return signals


__all__ = ["AlertSignal", "evaluate_event_alerts", "evaluate_metric_alerts"]
