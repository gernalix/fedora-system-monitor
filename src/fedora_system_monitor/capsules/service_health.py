"""Per-service systemd health projection to independent Uptime Kuma push monitors."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
import hashlib
import json
import re
import time
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from fedora_system_monitor.capsules.collectors.common import external, operator_external
from fedora_system_monitor.capsules.kuma_admin import KumaMonitorSpec
from fedora_system_monitor.capsules.notifications import (
    NotificationResult,
    configured_push_keys,
    send_named_heartbeat,
)


def service_monitor_key(state_id: str) -> str:
    """Stable, TOML-safe endpoint key for one systemd service identity."""
    identity = state_id.strip()
    slug = re.sub(r"[^a-z0-9]+", "_", identity.lower()).strip("_") or "service"
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:10]
    return f"service_{slug[:72]}_{digest}"


def service_monitor_spec(state_id: str) -> KumaMonitorSpec:
    identity = state_id.strip()
    if not identity:
        raise ValueError("service identity must not be empty")
    return KumaMonitorSpec(
        service_monitor_key(identity),
        f"Fedora Service · {identity}",
        f"Central systemd health for {identity}; daemon liveness or configured job freshness is pushed by Fedora System Monitor.",
        180,
        60,
        2,
    )


def service_monitor_specs(state_ids: Iterable[str]) -> tuple[KumaMonitorSpec, ...]:
    return tuple(service_monitor_spec(identity) for identity in sorted({item.strip() for item in state_ids if item.strip()}))


def _details(row: Mapping[str, Any]) -> dict[str, Any]:
    raw = row.get("details_json")
    if not raw:
        return {}
    try:
        value = json.loads(str(raw))
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def _fresh(timestamp: object, *, now: datetime, max_age_seconds: int) -> bool:
    try:
        observed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return False
    if observed.tzinfo is None:
        observed = observed.replace(tzinfo=timezone.utc)
    age = (now - observed.astimezone(timezone.utc)).total_seconds()
    return -30 <= age <= max_age_seconds


def _healthy(row: Mapping[str, Any], details: Mapping[str, Any], *, fresh: bool, collector_failed: bool) -> bool:
    if collector_failed or not fresh:
        return False
    active = str(details.get("active_state") or "") == "active"
    successful_oneshot = bool(details.get("successful_inactive_oneshot"))
    running_fresh_oneshot = bool(details.get("running_oneshot")) and details.get("freshness_ok") is True
    failed = (
        str(details.get("active_state") or "") == "failed"
        or str(details.get("result") or "") not in {"", "success"}
        or bool(details.get("restart_loop"))
        or details.get("freshness_ok") is False
    )
    return not failed and (active or successful_oneshot or running_fresh_oneshot)


def _completed_since_sample(config: dict[str, Any], state_id: str,
                            details: Mapping[str, Any], max_age_seconds: int) -> bool:
    """Recheck an expired in-flight job only when its sample proves the manager and time."""
    user = state_id.startswith("user:")
    unit = state_id.removeprefix("user:")
    observed = details.get("activation_sample_us")
    limit = details.get("freshness_seconds")
    if (details.get("running_oneshot") is not True or details.get("freshness_ok") is not False
            or details.get("active_state") != "activating"
            or details.get("sub_state") not in ("start-pre", "start", "start-post")
            or details.get("type") != "oneshot" or details.get("load_state") != "loaded"
            or details.get("result") != "success" or details.get("restart_loop") is not False
            or details.get("scope") != ("user" if user else "system") or details.get("unit") != unit
            or not re.fullmatch(r"[A-Za-z0-9@_.:-]+\.service", unit)
            or type(observed) is not int or observed <= 0 or type(limit) is not int or limit <= 0):
        return False
    policy = config.get("services", {}).get("freshness_seconds", {})
    if not isinstance(policy, Mapping) or policy.get(state_id, policy.get(unit)) != limit:
        return False
    expected = {"Id": unit, "Type": "oneshot", "LoadState": "loaded", "ActiveState": "inactive",
                "SubState": "dead", "Result": "success", "ExecMainCode": "1", "ExecMainStatus": "0",
                "NRestarts": "0"}
    fields = [*expected, "ExecMainExitTimestampMonotonic", "InactiveEnterTimestampMonotonic"]
    show = ["systemctl", *(["--user"] if user else []), "show", "--property=" + ",".join(fields), "--", unit]
    query = operator_external if user else external
    try:
        result = query(config, show, timeout=2, max_output=4096)
        lines = result.stdout.strip().splitlines()
        if not result.ok or len(lines) != len(fields):
            return False
        latest = dict(line.split("=", 1) for line in lines)
        if any(latest.get(key) != value for key, value in expected.items()):
            return False
        exited = int(latest["ExecMainExitTimestampMonotonic"])
        inactive = int(latest["InactiveEnterTimestampMonotonic"])
    except (KeyError, ValueError, OSError):
        return False
    # In start-post the main command can have exited before the sample.
    # InactiveEnter confirms that the whole activation has since completed.
    current = time.monotonic_ns() // 1000
    return (0 < exited <= inactive <= current and observed < inactive
            and (observed < exited or details["sub_state"] == "start-post")
            and current - observed <= max_age_seconds * 1_000_000
            and current - exited <= limit * 1_000_000)


# Seek to the next service identity in idx_metrics_service_latest. A grouped
# MAX(id) visits every retained service sample on each minute heartbeat.
_LATEST_SERVICES = """
        WITH RECURSIVE units(device_id) AS (
          SELECT MIN(device_id) FROM periodic_metrics
          WHERE name='service.active' AND device_id IS NOT NULL
          UNION ALL
          SELECT (
            SELECT MIN(p.device_id) FROM periodic_metrics p
            WHERE p.name='service.active' AND p.device_id IS NOT NULL AND p.device_id>units.device_id
          ) FROM units WHERE device_id IS NOT NULL
        )
        SELECT p.device_id,p.value,p.timestamp_utc,p.details_json
        FROM units JOIN periodic_metrics p ON p.id=(
          SELECT id FROM periodic_metrics
          WHERE name='service.active' AND device_id=units.device_id
          ORDER BY id DESC LIMIT 1
        )
        WHERE units.device_id IS NOT NULL
        ORDER BY p.device_id
        """


def send_service_heartbeats(
    config: dict[str, Any],
    db: Any,
    *,
    collector_failed: bool = False,
    ping_ms: int | None = None,
    max_age_seconds: int = 180,
    now: datetime | None = None,
) -> list[NotificationResult]:
    """Push health for services that have an independently provisioned endpoint.

    Presence in the credential file is the explicit allowlist. This keeps stock
    Fedora services out while allowing newly registered custom services to start
    emitting immediately after their Kuma monitor is provisioned.
    """
    configured = configured_push_keys(config)
    service_keys = {key for key in configured if key.startswith("service_")}
    if not service_keys:
        return []
    rows = db.query(_LATEST_SERVICES)
    selected: list[tuple[Mapping[str, Any], str, str]] = []
    for row in rows:
        state_id = str(row.get("device_id") or "").strip()
        if not state_id or state_id in config.get("services", {}).get("retired", []):
            continue
        endpoint = service_monitor_key(state_id)
        if endpoint in service_keys:
            selected.append((row, state_id, endpoint))
    if not selected:
        return []

    def send_one(candidate: tuple[Mapping[str, Any], str, str]) -> NotificationResult:
        row, state_id, endpoint = candidate
        # Evaluate freshness near each send, including after another request stalls.
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        details = _details(row)
        fresh = _fresh(row.get("timestamp_utc"), now=current, max_age_seconds=max_age_seconds)
        custom = config.get("services", {}).get("health_reports", {}).get(state_id)
        confirmed = (fresh and not collector_failed and custom is None
                     and details.get("freshness_ok") is False
                     and _completed_since_sample(config, state_id, details, max_age_seconds))
        if confirmed:
            if now is None:
                current = datetime.now(timezone.utc)
            fresh = _fresh(row.get("timestamp_utc"), now=current, max_age_seconds=max_age_seconds)
            # Only update the delivery projection. Keep the original sample in history.
            details = {**details, "active_state": "inactive", "sub_state": "dead",
                       "successful_inactive_oneshot": True, "running_oneshot": False, "freshness_ok": True}
        healthy = _healthy(row, details, fresh=fresh, collector_failed=collector_failed)
        active_state = str(details.get("active_state") or "unknown")
        sub_state = str(details.get("sub_state") or "unknown")
        reason = "collector failed" if collector_failed else "stale sample" if not fresh else f"{active_state}/{sub_state}"
        if details.get("restart_loop"):
            reason += "; restart loop"
        if details.get("freshness_ok") is False:
            age = details.get("last_success_age_seconds")
            threshold = details.get("freshness_seconds")
            reason += f"; job freshness stale age={age if age is not None else 'missing'}s threshold={threshold}s"
        if confirmed and healthy:
            reason += "; success confirmed after sampling"
        message = f"{state_id}: {reason}"
        if isinstance(custom, dict):
            label = str(custom.get("label", "Controllo automatico"))
            try:
                report = json.loads(Path(custom["path"]).read_text())
                age = current.timestamp() - float(report["observed_at"])
                if not -30 <= age <= max_age_seconds:
                    raise ValueError("stale report")
                if not isinstance(report["message"], str) or not isinstance(report["healthy"], bool):
                    raise ValueError("invalid report")
                if (custom.get("standalone") is True and details.get("running_oneshot") is True
                        and active_state == "activating"):
                    # A periodic sample can miss every completion of a short
                    # job aligned with its own cadence. The fresh standalone
                    # receipt supplies positive freshness evidence while it runs;
                    # retain all service failure, sample and restart-loop checks.
                    healthy = _healthy(row, {**details, "freshness_ok": True},
                                       fresh=fresh, collector_failed=collector_failed)
                healthy = healthy and report["healthy"]
                message = report["message"][:3000]
                if collector_failed or not fresh:
                    message = label + ": il sistema di controllo non si aggiorna regolarmente.\n" + message
            except (OSError, ValueError, KeyError, TypeError):
                healthy = False
                message = label + ": il controllo non fornisce un resoconto aggiornato. Verificare il servizio di monitoraggio."
        return send_named_heartbeat(
            config,
            endpoint,
            healthy=healthy,
            message=message,
            ping_ms=ping_ms,
        )

    # Endpoints are independent; bounded fan-out prevents slow HTTPS requests
    # from consuming the entire minute collection interval.
    with ThreadPoolExecutor(max_workers=min(8, len(selected))) as executor:
        # Capture in the coordinator thread, after configured_push_keys loaded
        # its per-collection vault snapshot. Each worker needs its own Context,
        # sharing the already resolved immutable credential mapping in memory.
        futures = [executor.submit(copy_context().run, send_one, candidate)
                   for candidate in selected]
        return [future.result() for future in futures]


__all__ = [
    "send_service_heartbeats",
    "service_monitor_key",
    "service_monitor_spec",
    "service_monitor_specs",
]
