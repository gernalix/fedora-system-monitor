"""Administrative CLI and systemd coordinator for Fedora System Monitor."""

from __future__ import annotations

import argparse
import json
import logging
import os
import socket
import stat
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from zoneinfo import ZoneInfo

from fedora_system_monitor import __version__
from fedora_system_monitor.capsules.alerting import AlertSignal, evaluate_event_alerts, evaluate_metric_alerts, storage_alert_ignored
from fedora_system_monitor.capsules.collectors import CADENCE_SECONDS, CollectionResult, collect_scope
from fedora_system_monitor.capsules.collectors.common import operator_identity
from fedora_system_monitor.capsules.collectors.system import collect_db_check, database_integrity_records
from fedora_system_monitor.capsules.collectors.unit_resources import COMPLETION_METRICS, RELATIVE_FLOORS, split_unit
from fedora_system_monitor.capsules.command import (
    LockUnavailable,
    configure_logging,
    exclusive_lock,
    log_record,
    run_command,
)
from fedora_system_monitor.capsules.config import load_config, redact_text, validate_config
from fedora_system_monitor.capsules.database import Database, daily_restore_stage
from fedora_system_monitor.capsules.internet import settings as internet_settings
from fedora_system_monitor.capsules.event_jobs import send_event_job_heartbeats
from fedora_system_monitor.capsules.eventing import (
    build_device_event,
    build_lifecycle_event,
    build_network_event,
    classify_journal,
    stream_journal,
    stream_platform_profile,
    stream_power_profile_dbus,
)
from fedora_system_monitor.capsules.context_index import (
    build_context_window,
    build_incident_bundle,
    latest_incident,
    sync_context_index,
)
from fedora_system_monitor.capsules.graphics_incident import responsive_replacement_shell, stream_compositor_watch
from fedora_system_monitor.capsules.kuma_admin import DEFAULT_MONITORS, configure_push_monitors, runtime_descriptor
from fedora_system_monitor.capsules.notifications import (
    endpoint_key,
    integration_status,
    kuma_snapshot,
    notify_filesystem_free_changes,
    send_category_heartbeat,
    send_named_heartbeat,
)
from fedora_system_monitor.capsules.prompt_history_freshness import (
    ENDPOINT_KEY as PROMPT_HISTORY_FRESHNESS_KEY,
    MONITOR_SPEC as PROMPT_HISTORY_FRESHNESS_MONITOR,
    prompt_history_freshness,
)
from fedora_system_monitor.capsules.resource_rescue.pressure import fields
from fedora_system_monitor.capsules.service_health import send_service_heartbeats, service_monitor_specs
from fedora_system_monitor.capsules.prometheus import exposition as prometheus_exposition, serve as serve_prometheus
from fedora_system_monitor.capsules.reporting import (
    alerts_report,
    build_daily_summary,
    dashboard_report,
    disks_report,
    errors_report,
    events_report,
    export_rows,
    health_report,
    metrics_report,
    network_report,
    render,
    service_history_report,
    services_report,
    software_report,
    status_report,
    timeline_report,
    trends_report,
)
from fedora_system_monitor.capsules.smart_action import maybe_notify_smart_alert, run_cli as run_smart_alert_cli, smart_alert_from_event
from fedora_system_monitor.capsules.systemd_history import (
    DEFAULT_COLLECTOR as SYSTEMD_HISTORY_COLLECTOR,
    DEFAULT_REGISTRY as SYSTEMD_HISTORY_REGISTRY,
    add_cli_subcommand as add_systemd_cli_subcommand,
    build_runtime_snapshot,
    history_status,
    import_history,
)


LOGGER = logging.getLogger("fedora-system-monitor")
SOURCE_ROOT = Path(__file__).resolve().parents[3]
if SOURCE_ROOT.name == "src":
    # In a checkout, config/ and systemd/ are siblings of src/.
    SOURCE_ROOT = SOURCE_ROOT.parent
SYSTEM_CONFIG = Path("/etc/fedora-system-monitor/config.toml")
PROJECT_CONFIG = SOURCE_ROOT / "config/fedora-system-monitor.toml"
MEGAVAULT_CLI = Path("/home/daniele/MegaVault/megavault.py")
MEGAVAULT_SERVICE_SNAPSHOT = Path("/run/fedora-system-monitor/megavault-systemd-snapshot.json")
SERVICE_RESOURCE_ADVISORIES = frozenset(
    f"service.resource.{metric}" for metric in (*RELATIVE_FLOORS, *COMPLETION_METRICS)
)
DEFAULT_UNITS = (
    "fedora-system-monitor-events.service",
    "fedora-system-monitor-lifecycle.service",
    "fedora-system-monitor-fast.timer",
    "fedora-system-monitor-hourly.timer",
    "fedora-system-monitor-daily.timer",
    "fedora-system-monitor-weekly.timer",
    "fedora-system-monitor-context.timer",
    "fedora-system-monitor-software.path",
)


def add_cli_subcommand(subparsers):
    from ..reporting.process_history import add_parser
    add_parser(subparsers)
    add_systemd_cli_subcommand(subparsers)
    from ..resource_rescue import add_parser as add_rescue_parser
    add_rescue_parser(subparsers)
    from ..internet.report import add_parser as add_internet_parser
    add_internet_parser(subparsers)
    calendar = subparsers.add_parser("timer-calendar", help="seven days of system and user timers")
    calendar.add_argument("--open", action="store_true", help="open the local calendar in the desktop browser")


def _default_config_path() -> Path:
    if SYSTEM_CONFIG.exists():
        return SYSTEM_CONFIG
    return PROJECT_CONFIG


def _load_runtime(args: argparse.Namespace, *, database: bool = True) -> tuple[dict[str, Any], Database | None]:
    config = load_config(args.config)
    if args.database:
        config["monitor"]["database_path"] = str(args.database)
    configure_logging(str(config["monitor"].get("log_level", "INFO")))
    if not database:
        return config, None
    db = Database(
        config["monitor"]["database_path"],
        hostname=config["monitor"].get("hostname") or socket.gethostname(),
        timezone_name=str(config["monitor"].get("timezone", "Europe/Copenhagen")),
    )
    db.record_config_version(config, source=str(args.config))
    return config, db


def _print(data: Any, args: argparse.Namespace, *, output_format: str | None = None) -> None:
    if (output_format is None and args.command == "collect" and args.scope == "fast"
            and not args.json and _stdout_is_journal()):
        # journald creates a separate record per line, including nested heartbeat fields.
        output_format = "json-line"
    print(render(data, output_format=output_format or ("json" if args.json else "text")))


def _systemd_states() -> list[dict[str, str]]:
    states: list[dict[str, str]] = []
    for unit in DEFAULT_UNITS:
        result = run_command(
            ["systemctl", "show", unit, "--property=LoadState,ActiveState,SubState,UnitFileState", "--value"],
            timeout=3,
        )
        values = result.stdout.splitlines() if result.ok else []
        states.append(
            {
                "unit": unit,
                "load": values[0] if len(values) > 0 else "unknown",
                "active": values[1] if len(values) > 1 else "unknown",
                "sub": values[2] if len(values) > 2 else "unknown",
                "enabled": values[3] if len(values) > 3 else "unknown",
            }
        )
    return states


def _alert_transition_events(signals: Iterable[AlertSignal]) -> list[dict[str, Any]]:
    return [
        {
            "category": "alert",
            "name": "alert_opened" if signal.active else "alert_recovered",
            "severity": signal.severity if signal.active else "info",
            "source": "alert-engine",
            "device_id": signal.device_id,
            "details": {"alert_key": signal.key, "category": signal.category, "name": signal.name},
            "outcome": "open" if signal.active else "recovered",
            "dedup_key": f"alert-transition:{'open' if signal.active else 'recovery'}:{signal.key}",
        }
        for signal in signals
    ]


def _category_alert_endpoint(
    category: str, name: str, device_id: str | None, config: dict[str, Any]
) -> str | None:
    if category == internet_settings.NAMESPACE:
        return None  # The dedicated quality producer owns this incident.
    endpoint = endpoint_key(category)
    if endpoint == "services":
        if name in SERVICE_RESOURCE_ADVISORIES:
            return None
        identity = (device_id or "").removeprefix("systemd-unit:")
        # Resource identities include the manager. Reports use a bare
        # system name or user:<name> for the configured operator only.
        if name.startswith("service.resource."):
            try:
                manager, unit = split_unit(identity)
            except ValueError:
                return endpoint
            if manager == "system" and not unit.startswith("user:"):
                identity = unit
            elif manager == f"user:{operator_identity(config)[2]}":
                identity = "user:" + unit
            else:
                return endpoint
        report = config.get("services", {}).get("health_reports", {}).get(identity, {})
        if report.get("standalone") is True:
            return None
    return endpoint


def _endpoint_alert_snapshot(db: Database, endpoint: str, config: dict[str, Any]) -> tuple[dict[str, Any], str]:
    rows = [
        row for row in db.active_alerts()
        if _category_alert_endpoint(str(row["category"]), str(row["name"]), row.get("device_id"), config) == endpoint
    ]
    signature = {
        "healthy": not rows,
        "alerts": sorted(
            (str(row["alert_key"]), str(row["severity"])) for row in rows
        ),
    }
    if rows:
        messages = [str(row.get("message") or row["name"]) for row in rows[:3]]
        message = f"{endpoint}: " + "; ".join(messages)
    else:
        message = f"{endpoint}: recovered"
    return signature, message


def _partial_host_recovery(
    previous: object, current: dict[str, Any], transitions: list[AlertSignal], config: dict[str, Any]
) -> bool:
    """A recovery must not announce an unchanged older Host alert as a new outage."""
    if not current["alerts"] or not isinstance(previous, dict) or previous.get("healthy") is not False:
        return False
    if any(signal.active and _category_alert_endpoint(
        signal.category, signal.name, signal.device_id, config
    ) == "system" for signal in transitions):
        return False
    # Signatures read back from SQLite contain JSON lists instead of tuples.
    old = previous.get("alerts")
    if not isinstance(old, list) or not all(
        isinstance(item, (list, tuple)) and len(item) == 2 and all(isinstance(v, str) for v in item)
        for item in old
    ):
        return False
    return set(current["alerts"]) < {tuple(item) for item in old}


def _flush_transition_notifications(
    db: Database,
    transitions: list[AlertSignal],
    config: dict[str, Any],
) -> None:
    endpoints = {_category_alert_endpoint(signal.category, signal.name, signal.device_id, config) for signal in transitions}
    endpoints.discard(None)
    if not endpoints:
        return
    lock_directory = Path(str(config.get("monitor", {}).get("lock_path", db.path))).parent
    if not os.access(lock_directory, os.W_OK):
        lock_directory = db.path.parent
    try:
        with exclusive_lock(lock_directory / "notifications.lock", timeout=0.25):
            for endpoint in sorted(endpoints):
                for _ in range(3):
                    signature, message = _endpoint_alert_snapshot(db, endpoint, config)
                    previous = db.get_state(
                        f"endpoint:{endpoint}", {}, namespace="notification"
                    )
                    if previous == signature:
                        break
                    if endpoint == "system" and _partial_host_recovery(previous, signature, transitions, config):
                        # The next real collector heartbeat carries the remaining count.
                        # Do not synthesize an UP or claim delivery of a notification.
                        break
                    result = send_category_heartbeat(
                        config,
                        endpoint,
                        healthy=bool(signature["healthy"]),
                        message=message,
                    )
                    if not result.delivered:
                        break
                    db.set_state(
                        f"endpoint:{endpoint}", signature, namespace="notification"
                    )
                    for signal in transitions:
                        if _category_alert_endpoint(signal.category, signal.name, signal.device_id, config) == endpoint:
                            db.mark_alert_notification(signal.key, "delivered")
                    current, _ = _endpoint_alert_snapshot(db, endpoint, config)
                    if current == signature:
                        break
    except LockUnavailable:
        # The holder reconciles state after each send; heartbeat is the fallback.
        return


def _persist_signals(db: Database, signals: Iterable[AlertSignal], config: dict[str, Any]) -> list[AlertSignal]:
    transitions: list[AlertSignal] = []
    for signal in signals:
        if signal.active and storage_alert_ignored(signal.category, signal.details or {}, config):
            continue
        if signal.active:
            _, is_transition = db.open_alert_transition(
                signal.key,
                category=signal.category,
                name=signal.name,
                severity=signal.severity,
                source=signal.source,
                device_id=signal.device_id,
                details=signal.details or {},
                message=signal.message,
                occurred_at=signal.occurred_at,
            )
            if is_transition:
                transitions.append(signal)
        else:
            details = signal.details or {}
            version = None
            if signal.source == "compositor_reconciliation":
                version = (details["observed_alert_id"], details["observed_occurrences"])
            if db.recover_alert(signal.key, details=details, message=signal.message, expected_version=version):
                transitions.append(signal)

    if not transitions:
        return []
    db.insert_events(_alert_transition_events(transitions), dedup_window_seconds=30)

    _flush_transition_notifications(db, transitions, config)
    return transitions


def _compositor_recoveries(db: Database, config: dict[str, Any]) -> list[AlertSignal]:
    rows = db.query(
        "SELECT id, occurrence_count, alert_key, category, name, severity, device_id, "
        "last_seen_utc, details_json FROM alerts WHERE status='active' AND category='graphics' "
        "AND name='desktop_compositor_failure' AND source='compositor-watch' "
        "AND device_id='desktop-compositor'"
    )
    operator = str(config.get("monitor", {}).get("operator_user") or "daniele")
    recoveries = []
    for row in rows:
        try:
            details = json.loads(str(row["details_json"]))
        except json.JSONDecodeError:
            continue
        if not isinstance(details, dict):
            continue
        pid = responsive_replacement_shell(operator, str(row["last_seen_utc"]), details)
        if pid is None:
            continue
        recoveries.append(AlertSignal(
            key=row["alert_key"], category=row["category"], name=row["name"], severity=row["severity"],
            active=False, source="compositor_reconciliation", device_id=row["device_id"],
            message="Replacement GNOME Shell is stable and responds on the active Wayland session",
            details={"recovery_source": "responsive_wayland_compositor", "replacement_pid": pid,
                     "observed_alert_id": row["id"], "observed_occurrences": row["occurrence_count"]},
        ))
    return recoveries


def _derived_recoveries(
    db: Database,
    events: Iterable[dict[str, Any]],
    metrics: Iterable[dict[str, Any]] = (),
    *,
    scope: str = "",
    collector_healthy: bool = True,
    config: dict[str, Any] | None = None,
) -> list[AlertSignal]:
    event_list = list(events)
    successful_dnf = any(
        event.get("source") == "dnf5_history" and event.get("outcome") == "ok"
        for event in event_list
    )
    rows = db.query(
        "SELECT alert_key,category,name,severity,source,device_id FROM alerts "
        "WHERE status='active' AND name='dnf_transaction_failed'"
    ) if successful_dnf else []
    recoveries = [
        AlertSignal(
            key=row["alert_key"],
            category=row["category"],
            name=row["name"],
            severity=row["severity"],
            active=False,
            message="a later DNF transaction completed successfully",
            source="dnf5_history",
            device_id=row["device_id"] or "host",
            details={"recovery_source": "later_successful_transaction"},
        )
        for row in rows
    ]
    if collector_healthy:
        if scope == "five_minute" and not any(
            event.get("category") == "graphics" and event.get("severity") in ("critical", "emergency")
            for event in event_list
        ):
            recoveries.extend(_compositor_recoveries(db, config or {}))
        try:
            current_boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            current_boot_id = ""
        if current_boot_id:
            oom_rows = db.query(
                "SELECT alert_key,category,name,severity,source,device_id,details_json FROM alerts "
                "WHERE status='active' AND name IN ('oom_kill','oom_killer')"
            )
            for row in oom_rows:
                try:
                    details = json.loads(str(row.get("details_json") or "{}"))
                except json.JSONDecodeError:
                    details = {}
                journal_identity = details.get("journal_identity") or {}
                alert_boot_id = str(journal_identity.get("boot_id") or details.get("boot_id") or "")
                if alert_boot_id and alert_boot_id != current_boot_id:
                    recoveries.append(
                        AlertSignal(
                            key=row["alert_key"],
                            category=row["category"],
                            name=row["name"],
                            severity=row["severity"],
                            active=False,
                            message="OOM alert belongs to a previous boot",
                            source="boot_reconciliation",
                            device_id=row["device_id"] or "host",
                            details={"recovery_source": "new_boot"},
                        )
                    )
        smartd_rows = db.query(
            "SELECT alert_key,category,name,severity,source,device_id,details_json FROM alerts "
            "WHERE status='active' AND name='smartd_smart_alert'"
        )
        if smartd_rows:
            scan = run_command(["smartctl", "--scan-open"], timeout=8, max_output=64_000)
            scanned_devices = {
                line.split()[0]
                for line in (scan.stdout if scan.ok else "").splitlines()
                if line.startswith("/dev/")
            }
            for row in smartd_rows:
                try:
                    details = json.loads(str(row.get("details_json") or "{}"))
                except json.JSONDecodeError:
                    details = {}
                device_node = str(details.get("device_node") or "")
                message = str(details.get("smartd_message") or "")
                if (
                    device_node.startswith("/dev/")
                    and "No such device" in message
                    and not Path(device_node).exists()
                    and scan.ok
                    and device_node not in scanned_devices
                ):
                    recoveries.append(
                        AlertSignal(
                            key=row["alert_key"],
                            category=row["category"],
                            name=row["name"],
                            severity=row["severity"],
                            active=False,
                            message="smartd device node is absent from current SMART discovery",
                            source="smartd_reconciliation",
                            device_id=row["device_id"] or "host",
                            details={"recovery_source": "smartd_device_absent", "device_node": device_node},
                        )
                    )
    if scope == "five_minute" and collector_healthy:
        from .filesystem_recovery import readonly_recoveries
        recoveries.extend(readonly_recoveries(db))
        observed_filesystems = {
            str(metric.get("device_id") or "")
            for metric in metrics
            if metric.get("name") == "filesystem.free_percent"
        }
        capacity_rows = db.query(
            "SELECT alert_key,category,name,severity,source,device_id FROM alerts "
            "WHERE status='active' AND name IN ('filesystem.free_percent','filesystem.inode_free_percent')"
        )
        recoveries.extend(
            AlertSignal(
                key=row["alert_key"],
                category=row["category"],
                name=row["name"],
                severity=row["severity"],
                active=False,
                message="filesystem is absent from a complete mounted-filesystem scan",
                source="mount_reconciliation",
                device_id=row["device_id"] or "host",
                details={"recovery_source": "filesystem_not_mounted"},
            )
            for row in capacity_rows
            if str(row["device_id"] or "") not in observed_filesystems
        )
    # Point-in-time kernel I/O alerts must remain visible for at least one full
    # journal lookback, but they must not remain active forever.  A successful
    # fifteen-minute collector with no fresh I/O event is explicit recovery
    # evidence because collect_journal_io scanned that complete window.
    io_names = {"disk_io_error", "kernel_io_error", "io_error", "nvme_error"}
    if scope == "fifteen_minute" and collector_healthy and not any(
        event.get("name") in io_names for event in event_list
    ):
        lookback = int(((config or {}).get("collection") or {}).get("journal_lookback_minutes", 20))
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=max(1, lookback))).isoformat()
        io_rows = db.query(
            "SELECT alert_key,category,name,severity,source,device_id FROM alerts "
            "WHERE status='active' AND name IN ('disk_io_error','kernel_io_error','io_error','nvme_error') AND last_seen_utc<?",
            (cutoff,),
        )
        recoveries.extend(
            AlertSignal(
                key=row["alert_key"],
                category=row["category"],
                name=row["name"],
                severity=row["severity"],
                active=False,
                message="no kernel I/O error in a complete journal lookback",
                source="kernel_journal",
                device_id=row["device_id"] or "host",
                details={"recovery_source": "clean_journal_lookback", "lookback_minutes": lookback},
            )
            for row in io_rows
        )
    if collector_healthy:
        if (config or {}).get("storage", {}).get("ignore_alert_mountpoints"):
            ignored_rows = db.query(
                "SELECT alert_key,category,name,severity,device_id,details_json FROM alerts "
                "WHERE status='active' AND category IN ('hardware','storage','filesystem')"
            )
            for row in ignored_rows:
                try:
                    details = json.loads(row.get("details_json") or "{}")
                except json.JSONDecodeError:
                    continue
                if storage_alert_ignored(row["category"], details, config or {}):
                    recoveries.append(AlertSignal(
                        key=row["alert_key"], category=row["category"], name=row["name"], severity=row["severity"],
                        active=False, message="mount point excluded by operator configuration",
                        source="configured_exclusion", device_id=row["device_id"] or "host",
                        details={"recovery_source": "configured_mountpoint_exclusion", "mount_point": details["mount_point"]},
                    ))
        unsafe_rows = db.query(
            "SELECT alert_key,category,name,severity,source,device_id,details_json FROM alerts "
            "WHERE status='active' AND name='unsafe_device_removal'"
        )
        for row in unsafe_rows:
            try:
                details = json.loads(str(row.get("details_json") or "{}"))
            except json.JSONDecodeError:
                details = {}
            mount_point = str(details.get("mount_point") or "")
            if not mount_point:
                continue
            mounted = run_command(
                ["findmnt", "--json", "--mountpoint", mount_point, "--output", "TARGET"],
                timeout=4,
                max_output=64_000,
            )
            try:
                exact_mount = mounted.ok and any(
                    item.get("target") == mount_point
                    for item in json.loads(mounted.stdout).get("filesystems", [])
                )
            except (ValueError, TypeError, AttributeError):
                exact_mount = False
            if exact_mount:
                recoveries.append(
                    AlertSignal(
                        key=row["alert_key"],
                        category=row["category"],
                        name=row["name"],
                        severity=row["severity"],
                        active=False,
                        message="mount point is present after unsafe removal",
                        source="mount_reconciliation",
                        device_id=row["device_id"] or "host",
                        details={
                            "recovery_source": "mount_point_present",
                            "mount_point": mount_point,
                        },
                    )
                )
    active_services: dict[str, str] | None = None
    for metric in metrics:
        if metric.get("name") != "service.active":
            continue
        details = metric.get("details") or {}
        healthy = bool(metric.get("value")) or bool(details.get("successful_inactive_oneshot"))
        if not healthy:
            continue
        key = f"service.active:{metric.get('device_id') or 'host'}"
        if active_services is None:
            active_services = {
                row["alert_key"]: row["severity"] for row in db.query(
                    "SELECT alert_key,severity FROM alerts WHERE status='active' AND alert_key GLOB 'service.active:*'"
                )
            }
        if key in active_services:
            recoveries.append(
                AlertSignal(
                    key=key,
                    category="service",
                    name="systemd_unit_failed",
                    severity=active_services[key],
                    active=False,
                    message="systemd service is healthy",
                    source="systemd",
                    device_id=str(metric.get("device_id") or "host"),
                    details={"recovery_source": "current_service_state"},
                )
            )
    return recoveries


def _daily_cgroup_memory() -> dict[str, int]:
    try:
        relative = next(
            Path(line[3:]) for line in Path("/proc/self/cgroup").read_text().splitlines()
            if line.startswith("0::")
        )
        if (not relative.is_absolute() or ".." in relative.parts
                or relative.name != "fedora-system-monitor-collect@daily.service"):
            return {}
        directory = Path("/sys/fs/cgroup") / relative.relative_to("/")
        stats = fields(directory / "memory.stat")
        values = {f"{key}_bytes": int(stats[key]) for key in ("anon", "file", "file_mapped", "kernel") if key in stats}
        for key in ("current", "peak"):
            values[f"{key}_bytes"] = int((directory / f"memory.{key}").read_text())
        return values
    except (OSError, StopIteration, ValueError):
        return {}


@contextmanager
def _record_daily_phase(phases: list[dict[str, Any]], name: str):
    # A worker killed at the deadline cannot return resource_phases. Its
    # parent already captures bounded stderr, including these INFO markers.
    log_record(LOGGER, "daily_begin", phase=name)
    started = time.monotonic()
    cpu_started = time.process_time()
    before = _daily_cgroup_memory()
    details: dict[str, Any] = {}
    try:
        yield details
    finally:
        wall_ms = round((time.monotonic() - started) * 1000)
        worker_cpu_ms = round((time.process_time() - cpu_started) * 1000)
        phases.append({"phase": name, "wall_ms": wall_ms, "worker_cpu_ms": worker_cpu_ms,
                       "memory_before": before, "memory_after": _daily_cgroup_memory(), **details})
        log_record(LOGGER, "daily_end", phase=name, wall_ms=wall_ms, **details)


@contextmanager
def _daily_stage(directory: Path):
    """Only the coordinator's fresh private directory or our own local temporary."""
    name = os.environ.get("_FSM_DAILY_STAGE")
    if not name:
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=directory, prefix=".fsm-daily-") as stage:
            yield Path(stage)
        return
    if not name.startswith(".fsm-daily-") or Path(name).name != name:
        raise ValueError("invalid daily backup staging name")
    path = directory / name
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700 or any(path.iterdir())):
        raise ValueError("unsafe daily backup staging directory")
    yield path


def _live_verified(check: Any) -> bool:
    return (isinstance(check, dict) and check.get("ok") is True and check.get("integrity") == ["ok"]
            and check.get("foreign_key_errors") == [] and isinstance(check.get("indexes"), dict)
            and check["indexes"].get("ok") is True)


def _restored_bytes_verified(phases: Any, file_size: int | None = None) -> bool:
    """Direct checks have no restore. A restore needs the full sequence and equal sizes."""
    if not isinstance(phases, list) or not all(isinstance(step, dict) for step in phases):
        return False
    names = [step.get("phase") for step in phases]
    if "backup_restore" not in names and "backup_compare" not in names:
        return True
    expected = ["backup_copy", "backup_restore", "backup_integrity", "backup_compare"]
    if [name for name in names if name in expected] != expected:
        return False
    restored = phases[names.index("backup_restore")].get("restored_bytes")
    verified = phases[names.index("backup_compare")].get("verified_bytes")
    return (type(restored) is int and type(verified) is int and restored == verified > 0
            and (file_size is None or file_size == verified))


def _daily_verified(maintenance: Any) -> bool:
    return (isinstance(maintenance, dict) and maintenance.get("backup_verified") is True
            and bool(maintenance.get("backup")) and isinstance(maintenance.get("retention"), dict)
            and _restored_bytes_verified(maintenance.get("resource_phases", []))
            and _live_verified(maintenance.get("db_check")))


def _maintenance_daily(config: dict[str, Any], db: Database) -> dict[str, Any]:
    timezone_name = str(config["monitor"].get("timezone", "Europe/Copenhagen"))
    zone = ZoneInfo(timezone_name)
    now_local = datetime.now(zone)
    phases: list[dict[str, Any]] = []
    with _record_daily_phase(phases, "summary"):
        summary = build_daily_summary(db.path, day=now_local.date().isoformat(), timezone_name=timezone_name)
    start_local = datetime.combine(now_local.date(), datetime.min.time(), tzinfo=zone)
    end_local = datetime.combine(now_local.date() + timedelta(days=1), datetime.min.time(), tzinfo=zone)
    db.insert_summary(
        "daily",
        summary,
        period_start=start_local,
        period_end=end_local,
        health=str(summary["health"]),
    )

    backup_directory = Path(config["monitor"]["backup_directory"])
    backup_path = backup_directory / f"monitor-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.sqlite3"
    with _daily_stage(backup_directory) as stage:
        candidate = stage / "candidate.sqlite3"
        db.backup(candidate, observe_phase=lambda name: _record_daily_phase(phases, name),
                  restore_stage=os.environ.get("_FSM_DAILY_VERIFY", ""))
        # Publish only the fully checked, closed file. Same filesystem, no
        # overwrite, no second copy. Never publish a database needing a WAL.
        if any(p.stat().st_size for p in stage.iterdir() if p != candidate):
            raise RuntimeError("daily backup has outstanding SQLite sidecars")
        if candidate.stat().st_mode & 0o007:
            raise RuntimeError("unsafe daily backup permissions")
        if not _restored_bytes_verified(phases, candidate.stat().st_size):
            raise RuntimeError("incomplete daily restore verification")
        os.link(candidate, backup_path)
    retention = config["retention"]
    with _record_daily_phase(phases, "retention"):
        retention_result = db.apply_retention(
            metric_days_by_cadence={
                60: retention["minute_days"],
                300: retention["five_minute_days"],
                900: retention["fifteen_minute_days"],
                3600: retention["hourly_days"],
                86400: retention["daily_days"],
            },
            event_days=retention["general_event_days"],
            hardware_event_days=retention["hardware_event_days"],
            alert_days=retention["alert_days"],
            inventory_daily_days=retention["inventory_daily_days"],
        )
    # Keep first-time index construction off the login/minute collector path.
    # The regular independent, integrity-checked backup above precedes the DDL.
    with _record_daily_phase(phases, "summary_index"):
        db.ensure_daily_summary_index()
    with _record_daily_phase(phases, "live_integrity"):
        check = db.db_check()
    pruned = 0
    if _live_verified(check):
        pruned = _prune_backups(
            backup_directory,
            int(retention["backup_daily_count"]),
            int(retention["backup_weekly_count"]),
            int(retention["backup_monthly_count"]),
        )
    return {
        "summary": summary,
        "backup": backup_path.name,
        "backup_verified": True,
        "backup_pruned": pruned,
        "retention": retention_result,
        "db_check": check,
        "resource_phases": phases,
    }


def _prune_backups(directory: Path, daily: int, weekly: int, monthly: int) -> int:
    candidates: list[tuple[Path, datetime]] = []
    for path in directory.glob("monitor-????????T??????Z.sqlite3"):
        try:
            stamp = datetime.strptime(path.name[8:24], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        candidates.append((path, stamp))
    candidates.sort(key=lambda item: item[1], reverse=True)
    keep: set[Path] = set(path for path, _ in candidates[:daily])
    weeks: set[tuple[int, int]] = set()
    months: set[tuple[int, int]] = set()
    for path, stamp in candidates:
        week = stamp.isocalendar()[:2]
        if len(weeks) < weekly and week not in weeks:
            weeks.add(week)
            keep.add(path)
        month = (stamp.year, stamp.month)
        if len(months) < monthly and month not in months:
            months.add(month)
            keep.add(path)
    deleted = 0
    for path, _ in candidates:
        if path not in keep:
            path.unlink()
            deleted += 1
    return deleted


def _persist_daily_integrity(
    db: Database, config: dict[str, Any], run_id: int, result: CollectionResult,
) -> tuple[int, int, list[AlertSignal]]:
    metrics = db.insert_metrics(result.metrics, cadence_seconds=CADENCE_SECONDS["daily"], collector_run_id=run_id)
    events = db.insert_events(result.events, collector_run_id=run_id)
    transitions = _persist_signals(db, evaluate_event_alerts(result.events), config)
    return metrics, events, transitions


def _run_scope(scope: str, config: dict[str, Any], db: Database) -> dict[str, Any]:
    cadence = CADENCE_SECONDS.get(scope, 3600)
    if cadence <= 0:
        cadence = 3600
    run_id = db.start_collector_run(scope, cadence_seconds=cadence, details={"coordinator_pid": os.getppid()})
    metrics_inserted = events_inserted = 0
    maintenance: dict[str, Any] = {}
    try:
        result = collect_scope(scope, config, db)
        if scope == "minute":
            from fedora_system_monitor.capsules.desktop_notifications import import_inbox
            try:
                maintenance["desktop_notifications"] = import_inbox(db)
            except Exception as exc:
                result.errors.append(f"desktop_notifications: {type(exc).__name__}")
        metrics_inserted = db.insert_metrics(result.metrics, cadence_seconds=cadence, collector_run_id=run_id)
        if scope in ("minute", "five_minute") and internet_settings.enabled(config):
            from ..internet.incidents import process
            try:
                process(db, config, result.metrics)
            except Exception as exc:
                result.errors.append(f"internet_quality: {type(exc).__name__}")
        events_inserted = db.insert_events(result.events, collector_run_id=run_id)
        if result.process_snapshot is not None:
            maintenance["process_history"] = db.insert_process_snapshot(result.process_snapshot, config["process_history"])
        if result.hardware_inventory:
            db.insert_hardware_snapshot(result.hardware_inventory)
        if result.software_inventory:
            db.insert_software_snapshot(result.software_inventory)
        # Do not hold the write lock across commands, notifications or recovery queries.
        with db.alert_condition_batch() as (read_state, write_state):
            signals = evaluate_metric_alerts(result.metrics, config, read_state, write_state)
        signals.extend(evaluate_event_alerts(result.events))
        signals.extend(
            _derived_recoveries(
                db,
                result.events,
                result.metrics,
                scope=scope,
                collector_healthy=not result.errors,
                config=config,
            )
        )
        transitions = _persist_signals(db, signals, config)
        telegram_changes = (
            notify_filesystem_free_changes(result.metrics, config, db)
            if scope == "five_minute"
            else []
        )
        if scope == "daily":
            try:
                maintenance = _maintenance_daily(config, db)
            except Exception:
                # Preserve the live health observation if maintenance could not reach its full check.
                try:
                    fallback = collect_db_check(scope, config, db, quick=True)
                    added_metrics, added_events, _ = _persist_daily_integrity(db, config, run_id, fallback)
                    metrics_inserted += added_metrics
                    events_inserted += added_events
                except Exception as exc:
                    LOGGER.warning("daily integrity fallback could not record diagnostics: %s", type(exc).__name__)
                raise
            integrity = database_integrity_records(scope, maintenance["db_check"]["integrity"], quick=False)
            added_metrics, added_events, integrity_transitions = _persist_daily_integrity(db, config, run_id, integrity)
            metrics_inserted += added_metrics
            events_inserted += added_events
            transitions.extend(integrity_transitions)
        elif scope == "weekly":
            retention = config["retention"]
            maintenance = {
                "db_check": db.db_check(),
                "retention": db.apply_retention(
                    metric_days_by_cadence={
                        60: retention["minute_days"],
                        300: retention["five_minute_days"],
                        900: retention["fifteen_minute_days"],
                        3600: retention["hourly_days"],
                        86400: retention["daily_days"],
                    },
                    event_days=retention["general_event_days"],
                    hardware_event_days=retention["hardware_event_days"],
                    alert_days=retention["alert_days"],
                    inventory_daily_days=retention["inventory_daily_days"],
                    compact=True,
                ),
            }
        outcome = "partial" if result.errors else "ok"
        if scope == "daily" and not _daily_verified(maintenance):
            outcome = "error"
            result.errors.insert(0, "daily database verification failed")
        db.finish_collector_run(
            run_id,
            outcome=outcome,
            metrics_inserted=metrics_inserted,
            events_inserted=events_inserted,
            error_message="; ".join(result.errors[:10]) if result.errors else None,
            details={
                "collector_duration_ms": result.duration_ms,
                "errors": result.errors[:20],
                "hardware_inventory": len(result.hardware_inventory),
                "software_inventory": len(result.software_inventory),
                "alert_transitions": len(transitions),
                "telegram_free_space": [item.__dict__ for item in telegram_changes],
                "maintenance": maintenance,
            },
        )
        return {
            "scope": scope,
            "outcome": outcome,
            "duration_ms": result.duration_ms,
            "metrics": metrics_inserted,
            "events": events_inserted,
            "hardware_inventory": len(result.hardware_inventory),
            "software_inventory": len(result.software_inventory),
            "errors": result.errors,
            "alert_transitions": len(transitions),
            "telegram_free_space": [item.__dict__ for item in telegram_changes],
            "maintenance": maintenance,
        }
    except Exception as exc:
        message = redact_text(exc)[:500]
        db.finish_collector_run(
            run_id,
            outcome="error",
            metrics_inserted=metrics_inserted,
            events_inserted=events_inserted,
            error_message=message,
        )
        raise


def _stdout_is_journal() -> bool:
    stream = os.environ.get("JOURNAL_STREAM")
    if not stream:
        return False
    try:
        stat = os.fstat(sys.stdout.fileno())
    except (OSError, ValueError):
        return False
    return stream == f"{stat.st_dev}:{stat.st_ino}"


def _daily_journal_receipt(result: dict[str, Any]) -> dict[str, Any]:
    # The complete snapshot has already been committed to summaries and collector_runs.
    maintenance = result.get("maintenance") or {}
    summary = maintenance.get("summary")
    if not isinstance(summary, dict):
        return result
    fields = ("day", "health", "active_alerts", "new_alerts", "resolved_alerts")
    header = {field: summary[field] for field in fields if field in summary}
    header["current_series"] = len(summary.get("current", []))
    header["event_groups"] = len(summary.get("event_counts", []))
    return {**result, "maintenance": {**maintenance, "summary": header}}


def _run_isolated_scope(args: argparse.Namespace, scope: str, config: dict[str, Any], db: Database) -> dict[str, Any]:
    deadlines = {
        "minute": 45,
        "five_minute": 50,
        "fifteen_minute": 120,
        "hourly": 600,
        "daily": 1200,
        "weekly": 900,
        "software_event": 120,
    }
    boundary_id = _latest_collector_run_id(db)
    command = [
        sys.executable,
        "-m",
        "fedora_system_monitor",
        "--config",
        str(args.config),
        "--database",
        str(db.path),
        "collect-worker",
        scope,
        "--json",
    ]
    journal_receipt = scope == "daily" and not getattr(args, "json", False) and _stdout_is_journal()
    if journal_receipt:
        command.append("--journal-receipt")
    directory = config.get("monitor", {}).get("backup_directory") if scope == "daily" else None
    staging = None
    if directory:
        try:
            Path(directory).mkdir(parents=True, exist_ok=True)
            staging = tempfile.TemporaryDirectory(dir=directory, prefix=".fsm-daily-")
        except OSError as exc:
            # Keep the worker's failure handling, including live diagnostics.
            LOGGER.warning("daily staging unavailable: %s", type(exc).__name__)
    if staging is not None:
        # The parent owns cleanup even if the worker is killed mid-check.
        with staging as stage, daily_restore_stage(db.path, Path(stage)) as verify:
            result = run_command(command, timeout=deadlines[scope], max_output=2_000_000,
                                 env={"_FSM_DAILY_STAGE": Path(stage).name,
                                      "_FSM_DAILY_VERIFY": verify})
    else:
        result = run_command(command, timeout=deadlines[scope], max_output=2_000_000)
    if result.ok:
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict) and payload.get("scope") == scope:
            return payload
    persisted = _latest_persisted_scope_result(db, scope, boundary_id)
    if persisted is not None and not (scope == "daily" and result.timed_out):
        return _daily_journal_receipt(persisted) if journal_receipt else persisted
    reason = "collector deadline exceeded" if result.timed_out else "collector subprocess failed"
    diagnostics = _subprocess_diagnostics(result)
    # run_command has reaped the timed-out child. Only finish its own
    # unambiguous attempt under the scope lock. Count any committed samples.
    interrupted = db.query(
        """
        SELECT r.id,
               (SELECT COUNT(*) FROM periodic_metrics WHERE collector_run_id=r.id) AS metrics,
               (SELECT COUNT(*) FROM events WHERE collector_run_id=r.id) AS events
        FROM collector_runs r
        WHERE r.name=? AND r.id>? AND r.outcome='running'
          AND json_extract(r.details_json,'$.coordinator_pid')=?
        LIMIT 2
        """,
        (scope, boundary_id, os.getpid()),
    ) if result.timed_out else []
    details = {"isolated": True, "subprocess": diagnostics}
    metrics = events = 0
    if len(interrupted) == 1:
        run = interrupted[0]
        metrics, events = int(run["metrics"]), int(run["events"])
        db.finish_collector_run(run["id"], outcome="error", error_message=reason,
                                metrics_inserted=metrics, events_inserted=events, details=details)
    else:
        db.record_collector_run(
            scope,
            cadence_seconds=max(1, CADENCE_SECONDS.get(scope, 3600)),
            outcome="error",
            error_message=reason,
            details=details,
        )
    event = {
        "category": "collector",
        "name": "collector_timeout" if result.timed_out else "collector_failure",
        "severity": "warning",
        "source": "coordinator",
        "device_id": scope,
        "outcome": "timeout" if result.timed_out else "error",
        "error_message": reason,
        "dedup_key": f"collector:{scope}:{'timeout' if result.timed_out else 'failure'}",
    }
    events += db.insert_events(event, dedup_window_seconds=300)
    return {"scope": scope, "outcome": "error", "duration_ms": result.duration_ms,
            "metrics": metrics, "events": events, "hardware_inventory": 0, "software_inventory": 0,
            "errors": [reason], "alert_transitions": 0, "maintenance": {}, "subprocess": diagnostics}


def _latest_collector_run_id(db: Database) -> int:
    # New runs append after the same rowid boundary for every scope.
    # Filter by scope during recovery, avoiding a scan of all its prior runs.
    rows = db.query("SELECT COALESCE(MAX(id), 0) AS boundary_id FROM collector_runs")
    return int(rows[0]["boundary_id"] or 0)


def _subprocess_diagnostics(result: Any) -> dict[str, Any]:
    return {
        "returncode": int(getattr(result, "returncode", 0)),
        "timed_out": bool(getattr(result, "timed_out", False)),
        "stderr": redact_text(str(getattr(result, "stderr", "")))[:1000],
    }


def _latest_persisted_scope_result(db: Database, scope: str, boundary_id: int) -> dict[str, Any] | None:
    rows = db.query(
        """
        SELECT outcome,duration_ms,metrics_inserted,events_inserted,error_message,details_json
        FROM collector_runs
        WHERE name = ? AND id > ? AND outcome IN ('ok', 'partial')
        ORDER BY id DESC
        LIMIT 1
        """,
        (scope, boundary_id),
    )
    if not rows:
        return None
    row = rows[0]
    try:
        details = json.loads(str(row.get("details_json") or "{}"))
    except json.JSONDecodeError:
        details = {}
    errors = details.get("errors")
    if not isinstance(errors, list):
        errors = [str(row["error_message"])] if row.get("error_message") else []
    return {
        "scope": scope,
        "outcome": str(row["outcome"]),
        "duration_ms": int(row["duration_ms"] or details.get("collector_duration_ms") or 0),
        "metrics": int(row["metrics_inserted"] or 0),
        "events": int(row["events_inserted"] or 0),
        "hardware_inventory": int(details.get("hardware_inventory") or 0),
        "software_inventory": int(details.get("software_inventory") or 0),
        "errors": [str(item) for item in errors],
        "alert_transitions": int(details.get("alert_transitions") or 0),
        "telegram_free_space": details.get("telegram_free_space") or [],
        "maintenance": details.get("maintenance") or {},
    }


_DISCORD_EXPORTER_SERVICE_ID = "user:discord-exporter-crawl.service"


def _discord_exporter_service_health(
    db: Database,
    *,
    minute_failed: bool,
    now: datetime | None = None,
) -> tuple[bool, str]:
    """Return independent health for the persistent Discord exporter user service."""

    rows = db.query(
        "SELECT value,timestamp_utc,details_json FROM periodic_metrics "
        "WHERE name='service.active' AND device_id=? ORDER BY id DESC LIMIT 1",
        (_DISCORD_EXPORTER_SERVICE_ID,),
    )
    if not rows:
        return False, "discord-exporter-crawl.service: no service sample"
    row = rows[0]
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    try:
        observed = datetime.fromisoformat(str(row["timestamp_utc"]).replace("Z", "+00:00"))
        if observed.tzinfo is None:
            observed = observed.replace(tzinfo=timezone.utc)
        age_seconds = (current - observed).total_seconds()
        fresh = -30 <= age_seconds <= 180
    except (TypeError, ValueError):
        fresh = False
    try:
        details = json.loads(str(row.get("details_json") or "{}"))
    except (AttributeError, json.JSONDecodeError):
        details = {}
    active_state = str(details.get("active_state") or "unknown")
    sub_state = str(details.get("sub_state") or "unknown")
    try:
        active = float(row["value"] or 0) > 0
    except (TypeError, ValueError):
        active = False
    healthy = bool(active and fresh and not minute_failed)
    if minute_failed:
        reason = "minute collector failed"
    elif not fresh:
        reason = "service sample stale"
    else:
        reason = f"{active_state}/{sub_state}"
    return healthy, f"discord-exporter-crawl.service: {reason}"


def _reconcile_megavault_service_runtime(config: dict[str, Any], db: Database) -> dict[str, Any]:
    """Project FSM evidence through MegaVault's existing canonical writer."""
    snapshot = build_runtime_snapshot(
        db.path,
        output=MEGAVAULT_SERVICE_SNAPSHOT,
        host_id="H0001",
        window_days=30,
        collector=SYSTEMD_HISTORY_COLLECTOR,
        registry=SYSTEMD_HISTORY_REGISTRY,
        user_unit_dir=Path("/home/daniele/.config/systemd/user"),
        user_account="daniele",
    )
    MEGAVAULT_SERVICE_SNAPSHOT.chmod(0o640)
    command = [
        "runuser", "--user", "daniele", "--", "python3", str(MEGAVAULT_CLI),
        "service-runtime", "reconcile", "--snapshot", str(MEGAVAULT_SERVICE_SNAPSHOT),
    ]
    result = run_command(command, timeout=180)
    if not result.ok:
        return {
            "status": "ERROR",
            "snapshot": snapshot,
            "error": redact_text(result.stderr).strip() or f"megavault_exit_{result.returncode}",
        }
    try:
        receipt = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"status": "ERROR", "snapshot": snapshot, "error": "megavault_invalid_json"}
    return {"status": "PASS", "snapshot": snapshot, "receipt": receipt}


def _collect_command(args: argparse.Namespace, config: dict[str, Any], db: Database) -> dict[str, Any]:
    with kuma_snapshot():
        return _collect_command_with_kuma_snapshot(args, config, db)


def _collect_command_with_kuma_snapshot(args: argparse.Namespace, config: dict[str, Any], db: Database) -> dict[str, Any]:
    scopes: list[str]
    if args.scope == "fast":
        scopes = ["minute"]
        now = time.time()
        for scope, minimum_age in (("five_minute", 270), ("fifteen_minute", 840)):
            last = db.get_state(f"last-success:{scope}", 0)
            if not isinstance(last, (int, float)) or now - float(last) >= minimum_age:
                scopes.append(scope)
    else:
        scopes = [args.scope]
    results = []
    lock_path = Path(config["monitor"]["lock_path"])
    if os.geteuid() != 0 and not os.access(lock_path.parent, os.W_OK):
        lock_path = db.path.parent / "collector.lock"
    for scope in scopes:
        # Keep maintenance jobs serialized, but do not hold minute collection
        # behind a slow daily run. SQLite still serializes each short write.
        lock_group = "minute" if scope == "minute" else "slow"
        scope_lock = lock_path.with_name(f"{lock_path.name}.{lock_group}")
        opportunistic = args.scope == "fast" and lock_group == "slow"
        try:
            with exclusive_lock(scope_lock, timeout=0 if opportunistic else 55):
                result = _run_isolated_scope(args, scope, config, db)
                if (scope == "daily" and result.get("outcome") != "error"
                        and (result.get("outcome") not in {"ok", "partial"}
                             or not _daily_verified(result.get("maintenance")))):
                    result = {**result, "outcome": "error",
                              "errors": [*result.get("errors", []), "incomplete daily verification"]}
                results.append(result)
                if result["outcome"] in {"ok", "partial"}:
                    db.set_state(f"last-success:{scope}", time.time())
        except LockUnavailable:
            if not opportunistic:
                raise
            # Minute samples are already committed. A concurrent maintenance
            # job must not prevent their heartbeat or claim slow work succeeded.
            results.append({"scope": scope, "outcome": "deferred", "duration_ms": 0,
                            "reason": "slow collector already running"})
    active_alerts = db.active_alerts()
    active_by_endpoint: dict[str, int] = {}
    for alert in active_alerts:
        key = _category_alert_endpoint(alert["category"], alert["name"], alert.get("device_id"), config)
        if key is not None:
            active_by_endpoint[key] = active_by_endpoint.get(key, 0) + 1
    heartbeat_categories: set[str] = set()
    if "minute" in scopes:
        heartbeat_categories.update(("system", "network", "services", "storage"))
    if any(scope in scopes for scope in ("five_minute", "fifteen_minute")):
        heartbeat_categories.update(("storage", "network"))
    if any(scope in scopes for scope in ("hourly", "daily", "weekly", "software_event")):
        heartbeat_categories.add("software")
    if any(scope in scopes for scope in ("hourly", "daily", "weekly")):
        heartbeat_categories.add("storage")
    failures = [
        f"{item.get('scope', 'unknown')} " + ("timeout" if item.get("subprocess", {}).get("timed_out") else "error")
        for item in results if item["outcome"] == "error"
    ]
    collection = "collector failed (" + ", ".join(failures) + ")" if failures else "collectors complete"
    duration = sum(int(item["duration_ms"]) for item in results)
    heartbeats = []
    for category in sorted(heartbeat_categories):
        active = active_by_endpoint.get(category, 0)
        heartbeat = send_category_heartbeat(
            config,
            category,
            healthy=not failures and (active == 0 or category == "system"),
            message=f"{category}: {collection}; active alerts={active}",
            ping_ms=duration,
        )
        heartbeats.append(heartbeat.__dict__)
        if heartbeat.delivered:
            signature, _ = _endpoint_alert_snapshot(db, category, config)
            db.set_state(f"endpoint:{category}", signature, namespace="notification")
    if "minute" in scopes and hasattr(db, "query"):
        minute_failed = any(
            item.get("scope") == "minute" and item.get("outcome") == "error"
            for item in results
        )
        if internet_settings.enabled(config):
            from ..internet.delivery import publish
            failed = minute_failed or any(
                str(error).startswith(("internet_quality:", "network_essential:", "network_detail:"))
                for item in results for error in item.get("errors", ())
            )
            try:
                heartbeats.extend(publish(db, config, failed))
            except Exception as exc:
                LOGGER.warning("Internet quality delivery failed: %s", type(exc).__name__)
        discord_healthy, discord_message = _discord_exporter_service_health(
            db,
            minute_failed=minute_failed,
        )
        discord_heartbeat = send_category_heartbeat(
            config,
            "discord_exporter",
            healthy=discord_healthy,
            message=discord_message,
            ping_ms=duration,
        )
        heartbeats.append(discord_heartbeat.__dict__)
        prompt_history_healthy, prompt_history_message = prompt_history_freshness(db)
        heartbeats.append(
            send_named_heartbeat(
                config,
                PROMPT_HISTORY_FRESHNESS_KEY,
                healthy=prompt_history_healthy,
                message=prompt_history_message,
                ping_ms=duration,
            ).__dict__
        )
        heartbeats.extend(
            item.__dict__
            for item in send_service_heartbeats(
                config,
                db,
                collector_failed=minute_failed,
                ping_ms=duration,
            )
        )
        heartbeats.extend(item.__dict__ for item in send_event_job_heartbeats(config, ping_ms=duration))
    output: dict[str, Any] = {"results": results, "heartbeats": heartbeats}
    if args.scope == "daily":
        output["passed"] = not failures
    if "hourly" in scopes:
        output["service_runtime_reconciliation"] = _reconcile_megavault_service_runtime(config, db)
    log_record(LOGGER, "collection_complete", scopes=scopes, outcomes=[item["outcome"] for item in results])
    return output


def _udev_properties(device: str) -> dict[str, str]:
    candidates = []
    block = Path("/dev") / device
    if block.exists():
        candidates = ["udevadm", "info", "--query=property", f"--name={block}"]
    else:
        sysfs = Path("/sys/bus/usb/devices") / device
        if sysfs.exists():
            candidates = ["udevadm", "info", "--query=property", f"--path={sysfs}"]
    if not candidates:
        return {}
    result = run_command(candidates, timeout=4, max_output=64_000)
    properties: dict[str, str] = {}
    if result.ok:
        for line in result.stdout.splitlines():
            key, separator, value = line.partition("=")
            if separator and key.isupper() and len(key) <= 80 and len(value) <= 1024:
                properties[key] = value
    size_path = Path("/sys/class/block") / device / "size"
    try:
        properties["SIZE_BYTES"] = str(int(size_path.read_text().strip()) * 512)
    except (OSError, ValueError):
        pass
    return properties


def _enrich_event_device(event: dict[str, Any]) -> dict[str, Any]:
    if event.get("device_id"):
        return event
    details = event.get("details") if isinstance(event.get("details"), dict) else {}
    device_node = str(details.get("device_node") or "")
    if device_node.startswith("/dev/"):
        properties = _udev_properties(Path(device_node).name)
        identity = build_device_event("change", device_node, properties, None).get("device_id")
        if identity:
            event["device_id"] = identity
            return event
    mount_point = str(details.get("mount_point") or "")
    if mount_point:
        result = run_command(["findmnt", "--json", "--target", mount_point, "--output", "UUID,LABEL,SOURCE"], timeout=4, max_output=64_000)
        if result.ok:
            try:
                filesystems = json.loads(result.stdout).get("filesystems", [])
                item = filesystems[0] if filesystems else {}
            except (json.JSONDecodeError, AttributeError):
                item = {}
            filesystem_uuid = str(item.get("uuid") or "").strip()
            if filesystem_uuid:
                event["device_id"] = f"fs-uuid:{filesystem_uuid.lower()}"
                details["filesystem_uuid"] = filesystem_uuid
                if item.get("label"):
                    details["label"] = str(item["label"])[:128]
    return event


def _hook_command(args: argparse.Namespace, config: dict[str, Any], db: Database) -> dict[str, Any]:
    action = args.hook_action
    if action == "shutdown" and args.only_if_stopping:
        system_state = run_command(["systemctl", "is-system-running"], timeout=3)
        if system_state.stdout.strip() != "stopping":
            return {"recorded": 0, "event": "shutdown_skipped_non_shutdown_stop", "alert_transitions": 0}
    event: dict[str, Any]
    if action.startswith("device-"):
        normalized = action.removeprefix("device-")
        cache_key = f"device-cache:{args.device}"
        properties = _udev_properties(args.device) if normalized != "remove" else {}
        cached = db.get_state(cache_key, {})
        if normalized == "remove" and not cached:
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline and not cached:
                time.sleep(0.05)
                cached = db.get_state(cache_key, {})
        identity_input = f"/dev/{args.device}" if Path("/sys/class/block", args.device).exists() else f"/sys/bus/usb/devices/{args.device}"
        event = build_device_event(normalized, identity_input, properties, cached)
        if normalized != "remove":
            db.set_state(cache_key, {"DEVICE_ID": event.get("device_id", ""), "details": event.get("details", {})})
    elif action == "network":
        allowlist = {
            key: os.environ[key]
            for key in (
                "CONNECTION_ID",
                "CONNECTION_TYPE",
                "DEVICE_IP_IFACE",
                "IP4_ADDRESS_0",
                "IP6_ADDRESS_0",
                "IP4_GATEWAY",
                "IP6_GATEWAY",
                "CONNECTIVITY_STATE",
            )
            if key in os.environ
        }
        event = build_network_event(args.interface, args.action, allowlist)
    else:
        event = build_lifecycle_event(action)
        boot_id = ""
        try:
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            pass
        event.setdefault("details", {})["boot_id"] = boot_id
        if action == "boot":
            try:
                boot_seconds = next(
                    int(line.split()[1])
                    for line in Path("/proc/stat").read_text().splitlines()
                    if line.startswith("btime ")
                )
                event["timestamp_utc"] = datetime.fromtimestamp(boot_seconds, timezone.utc).isoformat()
            except (OSError, StopIteration, ValueError):
                pass
            previous = db.get_state("lifecycle", {})
            if previous and not previous.get("clean_shutdown") and previous.get("boot_id") != boot_id:
                db.insert_events(
                    {
                        "category": "system",
                        "name": "unclean_boot",
                        "severity": "warning",
                        "source": "lifecycle",
                        "details": {"previous_boot_id": previous.get("boot_id", "")},
                        "outcome": "detected",
                        "dedup_key": f"unclean-boot:{boot_id}",
                    }
                )
            db.set_state("lifecycle", {"boot_id": boot_id, "clean_shutdown": False, "suspended": False})
        elif action == "shutdown":
            state = db.get_state("lifecycle", {})
            state.update({"boot_id": boot_id, "clean_shutdown": True})
            db.set_state("lifecycle", state)
        elif action in {"suspend", "resume"}:
            state = db.get_state("lifecycle", {})
            state["suspended"] = action == "suspend"
            db.set_state("lifecycle", state)
    inserted = db.insert_events([event], dedup_window_seconds=int(event.get("dedup_window_seconds", 30)))
    event_signals = evaluate_event_alerts([event])
    if event.get("name") == "device_connected" and event.get("device_id"):
        event_signals.append(
            AlertSignal(
                key=f"event:unsafe_device_removal:{event['device_id']}",
                category="hardware",
                name="unsafe_device_removal",
                severity="warning",
                active=False,
                message="device reconnected after unsafe removal",
                source="udev",
                device_id=str(event["device_id"]),
                details={"recovery_source": "device_reconnected"},
            )
        )
    transitions = _persist_signals(db, event_signals, config)
    return {"recorded": inserted, "event": event["name"], "alert_transitions": len(transitions)}


def _daemon(config: dict[str, Any], db: Database) -> int:
    def on_event(event: dict[str, Any]) -> None:
        _enrich_event_device(event)
        if event.get("name") == "smartd_smart_alert":
            alert = smart_alert_from_event(config, event)
            if alert is not None:
                maybe_notify_smart_alert(config, db, alert)
        _persist_signals(db, evaluate_event_alerts([event]), config)

    stop_event = threading.Event()

    def power_profile_worker() -> None:
        while not stop_event.is_set():
            try:
                matched = stream_power_profile_dbus(config, db, stop_event=stop_event, on_event=on_event)
                if not stop_event.is_set():
                    LOGGER.warning("power profile dbus follower exited after %s matched events", matched)
            except Exception as exc:  # noqa: BLE001 - daemon supervision must keep the journal follower alive.
                LOGGER.warning("power profile dbus follower failed: %s", redact_text(exc)[:300])
            stop_event.wait(3)

    def platform_profile_worker() -> None:
        while not stop_event.is_set():
            try:
                matched = stream_platform_profile(config, db, stop_event=stop_event, on_event=on_event)
                if not stop_event.is_set():
                    LOGGER.warning("platform profile watcher exited after %s matched events", matched)
            except Exception as exc:  # noqa: BLE001 - daemon supervision must keep the journal follower alive.
                LOGGER.warning("platform profile watcher failed: %s", redact_text(exc)[:300])
            stop_event.wait(3)

    def compositor_worker() -> None:
        while not stop_event.is_set():
            try:
                matched = stream_compositor_watch(config, db, stop_event, on_event=on_event)
                if not stop_event.is_set():
                    LOGGER.warning("compositor watcher exited after %s matched events", matched)
            except Exception as exc:  # noqa: BLE001 - keep journal capture alive if the watchdog fails.
                LOGGER.warning("compositor watcher failed: %s", redact_text(exc)[:300])
            stop_event.wait(3)

    from ..resource_rescue.watch import watch as watch_resources
    def resource_worker():
        while not stop_event.is_set():
            try:
                watch_resources(config,db,stop_event)
                if not config['resource_rescue']['enabled']: return
            except Exception as exc:
                LOGGER.warning("resource rescue watcher failed: %s",type(exc).__name__)
            stop_event.wait(10)
    threads = [
        threading.Thread(target=resource_worker,name="resource-rescue",daemon=True),
        threading.Thread(target=power_profile_worker, name="power-profile-dbus", daemon=True),
        threading.Thread(target=platform_profile_worker, name="platform-profile-sysfs", daemon=True),
        threading.Thread(target=compositor_worker, name="gnome-compositor-watch", daemon=True),
    ]
    for thread in threads:
        thread.start()
    try:
        matched = stream_journal(config, db, on_event=on_event)
    finally:
        stop_event.set()
        for thread in threads:
            thread.join(timeout=3)
    raise RuntimeError(f"journal follower exited unexpectedly after {matched} matched events")


def _backfill(args: argparse.Namespace, config: dict[str, Any], db: Database) -> dict[str, Any]:
    consolidation = db.consolidate_journal_events()
    fields = "MESSAGE,MESSAGE_ID,PRIORITY,_TRANSPORT,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,UNIT,JOB_RESULT,RESULT,_PID,_COMM,_EXE,_UID,COREDUMP_EXE,COREDUMP_COMM,COREDUMP_SIGNAL,COREDUMP_SIGNAL_NAME,COREDUMP_UNIT,COREDUMP_UID"
    command = [
        "journalctl",
        f"--since=-{max(1, args.since_hours)}h",
        "--output=json",
        "--no-pager",
        f"--output-fields={fields}",
        "_TRANSPORT=kernel",
        "+",
        "SYSLOG_IDENTIFIER=systemd",
        "+",
        "SYSLOG_IDENTIFIER=systemd-journald",
        "+",
        "SYSLOG_IDENTIFIER=systemd-sleep",
        "+",
        "_SYSTEMD_UNIT=udisks2.service",
        "+",
        "_SYSTEMD_UNIT=NetworkManager.service",
        "+",
        "_SYSTEMD_UNIT=smartd.service",
        "+",
        "SYSLOG_IDENTIFIER=gnome-shell",
        "+",
        "_COMM=gnome-shell",
        "+",
        "_SYSTEMD_USER_UNIT=org.gnome.Shell@wayland.service",
        "+",
        "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1",
    ]
    result = run_command(command, timeout=45, max_output=32_000_000)
    if not result.ok:
        raise RuntimeError("journal backfill command failed")
    inserted = matched = 0
    signals: list[AlertSignal] = []
    for line in result.stdout.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        event = classify_journal(entry, config)
        if event is None:
            continue
        _enrich_event_device(event)
        matched += 1
        identity = {
            "cursor": str(entry.get("__CURSOR", ""))[:1024],
            "boot_id": str(entry.get("_BOOT_ID", ""))[:64],
            "monotonic": str(entry.get("__MONOTONIC_TIMESTAMP", ""))[:32],
            "realtime": str(entry.get("__REALTIME_TIMESTAMP", ""))[:32],
        }
        if identity["cursor"] and db.journal_cursor_seen(identity["cursor"]):
            continue
        event.setdefault("details", {})["journal_identity"] = identity
        try:
            micros = int(identity["realtime"])
            event["timestamp_utc"] = datetime.fromtimestamp(micros / 1_000_000, timezone.utc).isoformat()
        except (ValueError, OSError, OverflowError):
            pass
        inserted += db.insert_events([event], dedup_window_seconds=int(event.get("dedup_window_seconds", 300)))
        db.mark_journal_cursor(identity["cursor"])
        signals.extend(evaluate_event_alerts([event]))
    transitions = _persist_signals(db, signals, config)
    return {
        "journal_records": len(result.stdout.splitlines()),
        "matched": matched,
        "inserted": inserted,
        "alert_transitions": len(transitions),
        **consolidation,
    }


def _self_test(config: dict[str, Any], *, system: bool) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def check(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": redact_text(detail)[:300]})

    with tempfile.TemporaryDirectory(prefix="fedora-system-monitor-test-") as temp:
        path = Path(temp) / "test.sqlite3"
        db = Database(path, hostname="self-test")
        try:
            check("database", db.db_check()["ok"])
            first = db.insert_events({"name": "dedup", "dedup_key": "self-test"})
            second = db.insert_events({"name": "dedup", "dedup_key": "self-test"})
            check("deduplication", first == 1 and second == 0)
            db.open_alert("self-test", category="system", name="self_test", message="simulation")
            recovered = db.recover_alert("self-test", message="simulation recovered")
            check("alert_recovery", recovered)
            add = build_device_event("add", "/dev/fsm-test", {"ID_FS_UUID": "1111-2222", "ID_MODEL": "Test"}, None)
            remove = build_device_event("remove", "/dev/fsm-test", {}, {"DEVICE_ID": add["device_id"]})
            check("device_add_remove", bool(add["device_id"]) and remove["device_id"] == add["device_id"])
            db.insert_events([add, remove], dedup_window_seconds=0)
            mount = build_device_event("mount", "/dev/fsm-test", {"ID_FS_UUID": "1111-2222", "MOUNT_POINT": "/mnt/fsm-test"}, None)
            unmount = build_device_event("unmount", "/dev/fsm-test", {"ID_FS_UUID": "1111-2222"}, None)
            check("mount_unmount", mount["name"] == "device_mounted" and unmount["name"] == "device_unmounted")
            timeout = run_command([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.05)
            check("command_timeout", timeout.timed_out)
            minute = collect_scope("minute", config, db)
            check("cpu_ram_swap", any(item["name"] == "memory.used_percent" for item in minute.metrics), "; ".join(minute.errors))
            check("failure_isolation", bool(minute.metrics))
            backup = db.backup(Path(temp) / "backup.sqlite3")
            check("backup", backup.exists())
            check("integrity", db.integrity_check() == ["ok"])
        finally:
            db.close()

    if system:
        unit_paths = sorted(Path("/etc/systemd/system").glob("fedora-system-monitor-*.service"))
        if not unit_paths:
            unit_paths = sorted((SOURCE_ROOT / "systemd").glob("*.service"))
        verify = run_command(["systemd-analyze", "verify", *map(str, unit_paths)], timeout=20)
        check("systemd_verify", verify.ok, verify.stderr)
        for unit in DEFAULT_UNITS:
            state = run_command(["systemctl", "is-enabled", unit], timeout=3)
            check(f"enabled:{unit}", state.ok)
    return {"passed": all(item["passed"] for item in checks), "checks": checks}


def _context_command(args: argparse.Namespace, config: dict[str, Any]) -> Any:
    context = config["context"]
    database_path = Path(config["monitor"]["database_path"])
    activitywatch_path = Path(args.activitywatch_data) if getattr(args, "activitywatch_data", None) else Path(context["activitywatch_data_path"])
    if args.context_command == "sync":
        output = Path(args.output_dir) if args.output_dir else Path(context["output_directory"])
        return sync_context_index(
            database_path,
            activitywatch_path,
            output,
            since_minutes=args.since_minutes,
            overlap_minutes=int(context["overlap_minutes"]),
            max_backfill_hours=int(context["max_backfill_hours"]),
            incident_before_minutes=int(context["incident_before_minutes"]),
            incident_after_minutes=int(context["incident_after_minutes"]),
            publish_git=bool(context["git_push"]) and not args.no_push,
            expected_repo=str(context["expected_repository"]),
            git_remote=str(context["git_remote"]),
            git_branch=str(context["git_branch"]),
            git_timeout_seconds=int(context["git_timeout_seconds"]),
        )
    if args.context_command == "around":
        return build_context_window(
            database_path,
            activitywatch_path,
            center=args.timestamp,
            before_minutes=args.before_minutes,
            after_minutes=args.after_minutes,
        )
    if args.context_command == "incident":
        before = int(context["incident_before_minutes"]) if args.before_minutes is None else args.before_minutes
        after = int(context["incident_after_minutes"]) if args.after_minutes is None else args.after_minutes
        return build_incident_bundle(
            database_path,
            activitywatch_path,
            args.incident_id,
            before_minutes=before,
            after_minutes=after,
        )
    if args.context_command == "latest":
        return latest_incident(database_path, incident_type=args.type) or {"incident": None}
    raise ValueError(f"unsupported context command: {args.context_command}")


def _report_command(args: argparse.Namespace, config: dict[str, Any], db: Database | None) -> Any:
    path = db.path if db is not None else Path(config["monitor"]["database_path"])
    if args.command == "process-history":
        from ..reporting.process_history import report
        return report(path, args)
    if args.command == "status":
        report = status_report(path)
        report["units"] = _systemd_states()
        report["uptime_kuma"] = integration_status(config)
        return report
    if args.command == "health":
        return health_report(path)
    if args.command == "events":
        return events_report(path, limit=args.limit, category=args.category, since_hours=args.since_hours)
    if args.command == "alerts":
        if args.resolve:
            if db is None:
                raise RuntimeError("resolving alerts requires write access")
            resolved = db.recover_alert(args.resolve, message="resolved by local administrator")
            return {"resolved": resolved, "alert_key": args.resolve}
        return alerts_report(path, active_only=not args.all, limit=args.limit)
    if args.command == "metrics":
        return metrics_report(path, name=args.name, limit=args.limit)
    if args.command == "disks":
        return disks_report(path)
    if args.command == "internet":
        from ..internet.report import report, text
        result = report(path, config, args.period, args.limit)
        if args.json:
            return result["incidents"] if args.incidents else result
        return text(result, args.incidents)
    if args.command == "network":
        return network_report(path)
    if args.command == "software":
        return software_report(path)
    if args.command == "services":
        return services_report(path)
    if args.command == "service-history":
        return service_history_report(path, since_days=args.since_days)
    if args.command == "dashboard":
        report = dashboard_report(path)
        report["kuma"] = integration_status(config)
        return report
    if args.command == "timeline":
        return timeline_report(path, since_hours=args.since_hours, limit=args.limit)
    if args.command == "trends":
        return trends_report(path)
    if args.command == "last-errors":
        return errors_report(path, limit=args.limit)
    if args.command == "daily-summary":
        return build_daily_summary(
            path,
            day=args.day,
            timezone_name=str(config["monitor"].get("timezone", "Europe/Copenhagen")),
        )
    raise ValueError(f"unsupported report command: {args.command}")


def execute(args: argparse.Namespace) -> int:
    """Execute one parsed CLI command.

    Argument parsing and user-facing error formatting intentionally remain in
    :mod:`fedora_system_monitor.app`; this capsule owns every runtime side
    effect and coordination decision.
    """
    if args.command == "timer-calendar":
        # A local calendar needs neither the production DB nor the configured providers.
        from ..timer_calendar import execute as timer_calendar
        return timer_calendar(as_json=args.json, launch=args.open)
    if args.command == "version":
        _print({"version": __version__}, args)
        return 0
    read_only_commands = {
        "status", "health", "events", "metrics", "disks", "network", "internet", "software",
        "services", "service-history", "dashboard", "timeline", "trends", "prometheus",
        "last-errors", "daily-summary", "export", "test", "context", "process-history", "resource-rescue",
    }
    if args.command == "alerts" and not args.resolve:
        read_only_commands.add("alerts")
    if args.command == "systemd-history" and args.systemd_history_command in {"status", "snapshot"}:
        read_only_commands.add("systemd-history")
    database_required = args.command not in {"config-check", "kuma-configure", "kuma-runtime", *read_only_commands}
    if args.command == "smart-alert" and (args.action in {"details", "disks"} or args.no_open):
        database_required = False
    config, db = _load_runtime(args, database=database_required)
    if args.command == "config-check":
        errors = validate_config(config)
        _print({"ok": not errors, "errors": errors, "uptime_kuma": integration_status(config)}, args)
        return 0 if not errors else 2
    if args.command == "kuma-runtime":
        _print(runtime_descriptor(), args)
        return 0
    if args.command == "kuma-configure":
        extra_specs = (PROMPT_HISTORY_FRESHNESS_MONITOR,) if args.prompt_history_freshness else ()
        output = configure_push_monitors(
            base_url=args.base_url,
            chrome_profile=args.chrome_profile,
            credentials_path=args.credentials or config["notifications"]["uptime_kuma_credentials"],
            specs=(*DEFAULT_MONITORS, *service_monitor_specs(args.service_unit), *extra_specs),
        )
        _print(output, args)
        return 0
    if args.command == "resource-rescue":
        from ..resource_rescue import execute as rescue_execute
        result=rescue_execute(args,config)
        if isinstance(result,int): return result
        _print(result,args)
        return 0
    if args.command == "context":
        _print(_context_command(args, config), args)
        return 0
    if args.command == "systemd-history" and args.systemd_history_command == "status":
        output = history_status(Path(config["monitor"]["database_path"]))
        _print(output, args)
        return 0 if output["ok"] else 1
    if args.command == "systemd-history" and args.systemd_history_command == "snapshot":
        output = build_runtime_snapshot(
            Path(config["monitor"]["database_path"]), output=args.output, host_id=args.host_id,
            window_days=args.window_days, collector=args.collector or SYSTEMD_HISTORY_COLLECTOR,
            registry=args.registry or SYSTEMD_HISTORY_REGISTRY, systemctl=args.systemctl,
            system_unit_dir=args.system_unit_dir, user_unit_dir=args.user_unit_dir,
            user_account=args.user_account,
        )
        _print(output, args)
        return 0
    if args.command == "test":
        output = _self_test(config, system=args.system)
        _print(output, args)
        return 0 if output["passed"] else 1
    if args.command == "smart-alert":
        output = run_smart_alert_cli(args, config, db)
        _print(output, args)
        return 0
    if args.command == "export":
        path = Path(config["monitor"]["database_path"])
        rows = export_rows(path, table=args.table, since_hours=args.since_hours, limit=args.limit)
        text = render(rows, output_format=args.format)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text + "\n", encoding="utf-8")
            _print({"rows": len(rows), "output": str(args.output), "format": args.format}, args)
        else:
            print(text)
        return 0
    if args.command == "prometheus":
        path = Path(config["monitor"]["database_path"])
        if args.once:
            print(prometheus_exposition(path), end="")
        else:
            serve_prometheus(path, listen=args.listen, port=args.port)
        return 0
    if args.command in read_only_commands:
        _print(_report_command(args, config, None), args)
        return 0
    assert db is not None
    try:
        if args.command == "db-check":
            output = db.db_check()
        elif args.command == "systemd-history":
            if args.initial_lookback_hours < 1 or args.fallback_lookback_hours < 1:
                raise ValueError("systemd history lookback hours must be positive")
            environment = os.environ.copy()
            if args.registry:
                environment["MEGAVAULT_REGISTRY_PATH"] = str(args.registry)
            if args.system_unit_dir:
                environment["SYSTEM_UNIT_DIR"] = str(args.system_unit_dir)
            if args.user_unit_dir:
                environment["USER_UNIT_DIR"] = str(args.user_unit_dir)
            output = import_history(
                db,
                journalctl=args.journalctl,
                collector=args.collector or SYSTEMD_HISTORY_COLLECTOR,
                registry=args.registry or SYSTEMD_HISTORY_REGISTRY,
                system_unit_dir=args.system_unit_dir,
                user_unit_dir=args.user_unit_dir,
                initial_lookback_hours=args.initial_lookback_hours,
                fallback_lookback_hours=args.fallback_lookback_hours,
                environment=environment,
            )
        elif args.command == "collect":
            output = _collect_command(args, config, db)
        elif args.command == "collect-worker":
            output = _run_scope(args.scope, config, db)
            if args.scope == "daily" and args.journal_receipt:
                output = _daily_journal_receipt(output)
        elif args.command == "daemon":
            return _daemon(config, db)
        elif args.command == "hook":
            output = _hook_command(args, config, db)
        elif args.command == "backfill":
            output = _backfill(args, config, db)
        else:
            output = _report_command(args, config, db)
        _print(output, args)
        return 1 if isinstance(output, dict) and output.get("passed") is False else 0
    finally:
        db.close()
