"""Optional, secret-safe Uptime Kuma and Telegram notifications."""

from __future__ import annotations

from fedora_system_monitor.capsules.operator_profile import OPERATOR_HOME

import os
import base64
import subprocess
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from fedora_system_monitor.capsules.alerting import AlertSignal
from fedora_system_monitor.capsules.config import KUMA_PAUSE_TARGETS, redact_text


@dataclass(frozen=True)
class NotificationResult:
    channel: str
    category: str
    attempted: bool
    delivered: bool
    status: str
    error: str = ""


def _credentials_path(config: dict[str, Any]) -> Path:
    credentials_directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if credentials_directory:
        candidate = Path(credentials_directory) / "uptime-kuma.toml"
        if candidate.is_file():
            return candidate
    return Path(
        config.get("notifications", {}).get(
            "uptime_kuma_credentials",
            str(OPERATOR_HOME / ".config/codex/secrets/fedora_system_monitor_uptime_kuma.toml"),
        )
    )


def _telegram_credentials_path(config: Mapping[str, Any]) -> Path:
    credentials_directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if credentials_directory:
        candidate = Path(credentials_directory) / "telegram.env"
        if candidate.is_file():
            return candidate
    return Path(
        str(
            config.get("notifications", {}).get(
                "telegram_credentials",
                str(OPERATOR_HOME / ".config/codex/secrets/telegram.env"),
            )
        )
    )


_DEFAULT_KUMA_PATH = (OPERATOR_HOME / ".config/codex/secrets/fedora_system_monitor_uptime_kuma.toml")
_KUMA_REFERENCE = 'FEDORA_SYSTEM_MONITOR_KUMA_ENV'
_KUMA_FIELD = 'KUMA_TOML_BASE64'
_KUMA_SNAPSHOT: ContextVar[dict[str, Any] | None] = ContextVar('kuma_snapshot', default=None)


@contextmanager
def kuma_snapshot():
    """Use one vault read per collection; discard it when the collection ends."""
    token = _KUMA_SNAPSHOT.set({})
    try:
        yield
    finally:
        _KUMA_SNAPSHOT.reset(token)


def _vault_kuma_data() -> dict[str, Any]:
    """Request only the selected field from the installed 1Password reader."""
    reader = (Path('/usr/local/sbin/op-credential') if os.geteuid() == 0
              else Path.home() / '.local/bin/op-credential')
    # No shell, inherited fields, bootstrap, debug output or persistent copy.
    # Return the selected data only over the private stdout pipe.
    child = ("import os,stat,sys; "
             "stat.S_ISFIFO(os.fstat(1).st_mode) or sys.exit(1); "
             "sys.stdout.buffer.write(os.environb[b'KUMA_TOML_BASE64'])")
    env = {k: os.environ[k] for k in ('HOME', 'USER', 'LANG', 'XDG_RUNTIME_DIR',
                                      'DBUS_SESSION_BUS_ADDRESS') if k in os.environ}
    try:
        result = subprocess.run(
            [str(reader), '--ref', _KUMA_REFERENCE, '--var', _KUMA_FIELD,
             '--', '/usr/bin/python3', '-IBS', '-c', child],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={**env, 'PATH': '/usr/bin:/bin'}, timeout=15,
        )
        if result.returncode or not result.stdout or len(result.stdout) > 21848:
            raise ValueError('reader unavailable')
        content = base64.b64decode(result.stdout, validate=True)
        if not content or len(content) > 16384:
            raise ValueError('invalid credential size')
        data = tomllib.loads(content.decode('utf-8'))
        endpoints, transport = data.get('push', {}), data.get('transport', {})
        if not isinstance(endpoints, dict) or not isinstance(transport, dict):
            raise ValueError('invalid section')
        # A quoted "false" must never enable plain HTTP.
        if not isinstance(transport.get('allow_insecure_http', False), bool):
            raise ValueError('invalid transport policy')
        for value in endpoints.values():
            if isinstance(value, str) and value.strip() and not urllib.parse.urlsplit(value.strip()).hostname:
                raise ValueError('invalid endpoint')
        return data
    except (OSError, ValueError, TypeError, RecursionError, subprocess.TimeoutExpired):
        raise ValueError('1Password Kuma credentials unavailable') from None


def _kuma_data(config: dict[str, Any]) -> dict[str, Any]:
    path = _credentials_path(config)
    if path == _DEFAULT_KUMA_PATH:
        snapshot = _KUMA_SNAPSHOT.get()
        if snapshot is None:
            return _vault_kuma_data()
        if 'data' not in snapshot and 'failed' not in snapshot:
            try:
                snapshot['data'] = _vault_kuma_data()
            except ValueError:
                snapshot['failed'] = True
        if snapshot.get('failed'):
            raise ValueError('1Password Kuma credentials unavailable')
        return snapshot['data']
    if path.stat().st_mode & 0o077:
        raise ValueError('credentials file permissions are unsafe')
    return tomllib.loads(path.read_text(encoding='utf-8'))


def _local_pauses(config: dict[str, Any]) -> list[str]:
    selected = config.get("notifications", {}).get("kuma_paused_monitors", [])
    if not isinstance(selected, list):
        return []
    return [name for name in KUMA_PAUSE_TARGETS if name in selected]


def _paused_result(config: dict[str, Any], key: str) -> NotificationResult | None:
    """Keep local checks and configured keys intact. Only skip the HTTP request."""
    if any(key in KUMA_PAUSE_TARGETS[name] for name in _local_pauses(config)):
        return NotificationResult("uptime-kuma", key, False, False, "paused locally")
    return None


def integration_status(config: dict[str, Any]) -> dict[str, Any]:
    """Return configuration state without returning any endpoint value."""
    paused = sorted(_local_pauses(config))
    policy = {"paused_locally": paused} if paused else {}
    try:
        data = _kuma_data(config)
    except PermissionError:
        return {
            **policy,
            "configured": None, "secure": None, "protected": True,
            "categories": [], "reason": "credentials are root-only; use sudo to verify integration",
        }
    except (OSError, ValueError):
        return {**policy, "configured": False, "secure": False, "categories": [], "reason": "credentials unavailable"}
    endpoints = data.get("push", {}) if isinstance(data, dict) else {}
    allow_http = bool(data.get("transport", {}).get("allow_insecure_http", False)) if isinstance(data, dict) else False
    configured = sorted(key for key, value in endpoints.items() if isinstance(value, str) and value.strip())
    secure = all(urllib.parse.urlsplit(endpoints[key]).scheme == "https" for key in configured)
    allowed = secure or (
        allow_http
        and configured
        and all(urllib.parse.urlsplit(endpoints[key]).scheme in {"http", "https"} for key in configured)
    )
    reason = "ready" if configured and secure else "ready with explicitly allowed HTTP" if allowed else "push URLs not configured with an allowed transport"
    return {**policy, "configured": bool(configured and allowed), "secure": secure, "categories": configured, "reason": reason}


def _load_endpoints(config: dict[str, Any]) -> dict[str, str]:
    try:
        data = _kuma_data(config)
    except (OSError, ValueError):
        return {}
    endpoints = data.get("push", {}) if isinstance(data, dict) else {}
    allow_http = bool(data.get("transport", {}).get("allow_insecure_http", False)) if isinstance(data, dict) else False
    return {
        str(key): str(value).strip()
        for key, value in endpoints.items()
        if isinstance(value, str)
        and value.strip()
        and urllib.parse.urlsplit(value).scheme in ({"http", "https"} if allow_http else {"https"})
    }


def configured_push_keys(config: dict[str, Any]) -> set[str]:
    """Return configured Kuma endpoint names without exposing endpoint values."""
    return set(_load_endpoints(config))


def _push(url: str, *, up: bool, message: str, ping_ms: int | None, timeout: float) -> tuple[bool, str]:
    parsed = urllib.parse.urlsplit(url)
    query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    query.update({"status": "up" if up else "down", "msg": redact_text(message)[:180]})
    if ping_ms is not None:
        query["ping"] = str(max(0, int(ping_ms)))
    target = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(query), ""))
    request = urllib.request.Request(target, headers={"User-Agent": "fedora-system-monitor/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            delivered = 200 <= response.status < 300
            return delivered, "delivered" if delivered else f"HTTP {response.status}"
    except urllib.error.HTTPError as error:
        error.close()
        return False, f"HTTP {error.code}"
    except Exception as exc:  # URL and token must never escape through exception text.
        return False, exc.__class__.__name__


def send_telegram_message(
    config: Mapping[str, Any], message: str, *, event_key: str = "filesystem", severity: str = "info",
    title: str = "Spazio su Fedora",
) -> NotificationResult:
    category = "internet_quality" if event_key.startswith("internet:") else "filesystem"
    credentials_path = _telegram_credentials_path(config)
    # The historical shared file is no longer authoritative. Other explicitly
    # configured files and native systemd credentials retain their own provider.
    use_vault = credentials_path == (OPERATOR_HOME / ".config/codex/secrets/telegram.env")
    try:
        if not use_vault and credentials_path.stat().st_mode & 0o077:
            return NotificationResult("telegram", category, False, False, "not configured")
    except OSError:
        return NotificationResult("telegram", category, False, False, "not configured")
    names = ("TELEGRAM_NOTIFY_CONFIG", "CREDENTIALS_DIRECTORY", "TELEGRAM_INSERT_BOT_NOISY_BOT_TOKEN",
             "NOISY_TELEGRAM_BOT_TOKEN", "TELEGRAM_BOT_TOKEN", "TELEGRAM_INSERT_BOT_NOISY_CHAT_ID",
             "NOISY_TELEGRAM_CHAT_ID", "TELEGRAM_CHAT_ID")
    saved = {name: os.environ.get(name) for name in names}
    try:
        import telegram_notify

        send_alert = getattr(telegram_notify, "send_alert", None)
        if not callable(send_alert):
            return NotificationResult(
                "telegram", category, False, False, "shared alert policy unavailable"
            )
        if use_vault:
            for name in names:
                os.environ.pop(name, None)
            token, chat_id = telegram_notify.config.get_config()
            os.environ["TELEGRAM_INSERT_BOT_NOISY_BOT_TOKEN"] = token
            os.environ["TELEGRAM_INSERT_BOT_NOISY_CHAT_ID"] = chat_id
        else:
            os.environ["TELEGRAM_NOTIFY_CONFIG"] = str(credentials_path)
        telegram_notify.load_config_files()
        telegram_notify.validate_config()
        state_directory = os.environ.get("STATE_DIRECTORY")
        state_path = Path(state_directory) / "telegram_alert_policy.sqlite" if state_directory else None
        status = send_alert(
            title, redact_text(message),
            event_key=f"fedora_system_monitor:{event_key}",
            severity=severity,
            state_path=state_path,
        )
        delivered = status in {"sent", "grouped"}
        accepted = delivered or status == "suppressed"
    except Exception as exc:
        delivered = False
        accepted = False
        status = exc.__class__.__name__
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
    return NotificationResult(
        "telegram",
        category,
        True,
        delivered,
        status,
        "" if accepted else status,
    )


def _gib(value: int) -> str:
    return f"{value / 1024**3:.2f} GiB"


def notify_filesystem_free_changes(
    metrics: Iterable[Mapping[str, Any]],
    config: Mapping[str, Any],
    db: Any,
) -> list[NotificationResult]:
    """Notify cumulative free-space changes for each underlying filesystem."""

    threshold = int(
        float(
            config.get("notifications", {}).get(
                "filesystem_free_change_gib",
                1.0,
            )
        )
        * 1024**3
    )
    selected: dict[str, Mapping[str, Any]] = {}
    for metric in metrics:
        if metric.get("name") != "filesystem_free_bytes":
            continue
        details = metric.get("details")
        if not isinstance(details, Mapping):
            continue
        identity = str(details.get("filesystem_id") or metric.get("device_id") or "").strip()
        mount_point = str(details.get("mount_point") or "").strip()
        if not identity or not mount_point:
            continue
        try:
            free_bytes = int(metric.get("value"))
        except (TypeError, ValueError):
            continue
        if free_bytes < 0:
            continue
        current = dict(metric)
        current["value"] = free_bytes
        previous = selected.get(identity)
        if previous is None:
            selected[identity] = current
            continue
        previous_details = previous.get("details", {})
        previous_mount = str(previous_details.get("mount_point") or "")
        if (mount_point != "/", len(mount_point), mount_point) < (
            previous_mount != "/",
            len(previous_mount),
            previous_mount,
        ):
            selected[identity] = current

    results: list[NotificationResult] = []
    for identity, metric in sorted(
        selected.items(),
        key=lambda item: str(item[1].get("details", {}).get("mount_point") or ""),
    ):
        free_bytes = int(metric["value"])
        mount_point = str(metric.get("details", {}).get("mount_point") or "")
        state_key = f"filesystem-free:{identity}"
        state = db.get_state(state_key, None, namespace="notification")
        baseline = state.get("notified_free_bytes") if isinstance(state, Mapping) else None
        if not isinstance(baseline, int):
            db.set_state(
                state_key,
                {
                    "notified_free_bytes": free_bytes,
                    "last_observed_free_bytes": free_bytes,
                    "mount_point": mount_point,
                },
                namespace="notification",
            )
            continue
        delta = free_bytes - baseline
        delivered = False
        if abs(delta) >= threshold:
            direction = "diminuito" if delta < 0 else "aumentato"
            action = "Controlla i file o il backup se continua a calare." if delta < 0 else "Nessuna azione necessaria."
            message = f"Lo spazio libero su {mount_point} è {direction} di {_gib(abs(delta))}. Ora disponibili: {_gib(free_bytes)}. {action}"
            notification = send_telegram_message(
                config, message, event_key=state_key,
                severity="warning" if delta < 0 else "info",
            )
            results.append(notification)
            # Suppression is a completed policy decision. Advance the baseline
            # without claiming a delivery or resubmitting this same observation.
            delivered = notification.delivered or notification.status == "suppressed"
        db.set_state(
            state_key,
            {
                "notified_free_bytes": free_bytes if delivered else baseline,
                "last_observed_free_bytes": free_bytes,
                "mount_point": mount_point,
            },
            namespace="notification",
        )
    return results


def endpoint_key(category: str) -> str:
    return {
        "filesystem": "storage",
        "hardware": "storage",
        "storage": "storage",
        "network": "network",
        "service": "services",
        "services": "services",
        "software": "software",
        "discord_exporter": "discord_exporter",
    }.get(category, "system")


def notify_signals(signals: Iterable[AlertSignal], config: dict[str, Any]) -> list[NotificationResult]:
    endpoints = _load_endpoints(config)
    timeout = float(config.get("notifications", {}).get("timeout_seconds", 5))
    results: list[NotificationResult] = []
    grouped: dict[str, list[AlertSignal]] = {}
    for signal in signals:
        grouped.setdefault(endpoint_key(signal.category), []).append(signal)
    for category, group in grouped.items():
        if category in endpoints and (paused := _paused_result(config, category)):
            results.append(paused)
            continue
        url = endpoints.get(category) or endpoints.get("heartbeat")
        if not url:
            results.append(NotificationResult("uptime-kuma", category, False, False, "not configured"))
            continue
        active = [signal for signal in group if signal.active]
        up = not active
        selected = active or group
        message = "; ".join(signal.message for signal in selected[:3])
        if up:
            message = f"RECOVERY: {message}"
        delivered, status = _push(url, up=up, message=message, ping_ms=None, timeout=timeout)
        results.append(NotificationResult("uptime-kuma", category, True, delivered, status, "" if delivered else status))
    return results


def send_heartbeat(config: dict[str, Any], *, healthy: bool, message: str, ping_ms: int | None = None) -> NotificationResult:
    endpoints = _load_endpoints(config)
    url = endpoints.get("system") or endpoints.get("heartbeat")
    if not url:
        return NotificationResult("uptime-kuma", "heartbeat", False, False, "not configured")
    delivered, status = _push(
        url,
        up=healthy,
        message=message,
        ping_ms=ping_ms,
        timeout=float(config.get("notifications", {}).get("timeout_seconds", 5)),
    )
    return NotificationResult("uptime-kuma", "heartbeat", True, delivered, status, "" if delivered else status)


def send_named_heartbeat(
    config: dict[str, Any],
    endpoint: str,
    *,
    healthy: bool,
    message: str,
    ping_ms: int | None = None,
) -> NotificationResult:
    """Send one heartbeat to an exact configured push endpoint key."""
    endpoints = _load_endpoints(config)
    url = endpoints.get(endpoint)
    if not url:
        return NotificationResult("uptime-kuma", endpoint, False, False, "not configured")
    if paused := _paused_result(config, endpoint):
        return paused
    delivered, status = _push(
        url,
        up=healthy,
        message=message,
        ping_ms=ping_ms,
        timeout=float(config.get("notifications", {}).get("timeout_seconds", 5)),
    )
    return NotificationResult("uptime-kuma", endpoint, True, delivered, status, "" if delivered else status)


def send_category_heartbeat(
    config: dict[str, Any],
    category: str,
    *,
    healthy: bool,
    message: str,
    ping_ms: int | None = None,
) -> NotificationResult:
    endpoints = _load_endpoints(config)
    category = endpoint_key(category)
    url = endpoints.get(category)
    if not url:
        return NotificationResult("uptime-kuma", category, False, False, "not configured")
    if paused := _paused_result(config, category):
        return paused
    timeout = float(config.get("notifications", {}).get("timeout_seconds", 5))
    inverted = category in {
        str(item)
        for item in config.get("notifications", {}).get("inverted_categories", [])
        if isinstance(item, str)
    }
    if inverted:
        delivered, status = _push(
            url,
            up=not healthy,
            message=message,
            ping_ms=ping_ms,
            timeout=timeout,
        )
        return NotificationResult("uptime-kuma", category, True, delivered, status, "" if delivered else status)
    # A DOWN heartbeat itself proves the producer is alive. Sending a transient
    # UP first produces a false recovery and reopens the same Kuma incident.
    delivered, status = _push(
        url,
        up=healthy,
        message=message,
        ping_ms=ping_ms,
        timeout=timeout,
    )
    return NotificationResult("uptime-kuma", category, True, delivered, status, "" if delivered else status)


__all__ = [
    "NotificationResult",
    "configured_push_keys",
    "endpoint_key",
    "integration_status",
    "notify_filesystem_free_changes",
    "notify_signals",
    "send_category_heartbeat",
    "send_heartbeat",
    "send_named_heartbeat",
    "send_telegram_message",
]
