"""One-time, token-safe Uptime Kuma monitor provisioning via an authenticated Chrome session."""

from __future__ import annotations

from fedora_system_monitor.capsules.operator_profile import OPERATOR_HOME

import json
import os
import secrets
import string
import subprocess
import tempfile
import threading
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit


@dataclass(frozen=True)
class KumaMonitorSpec:
    key: str
    name: str
    description: str
    interval: int
    retry_interval: int
    max_retries: int
    timeout: int = 48


DEFAULT_MONITORS = (
    KumaMonitorSpec("system", "Fedora Host", "Fedora host health: CPU, memory, swap, temperatures and critical kernel events.", 180, 60, 2),
    KumaMonitorSpec("storage", "Fedora Storage", "Fedora storage health: free space, inodes, read-only mounts, I/O errors and SMART.", 480, 180, 2),
    KumaMonitorSpec("network", "Fedora Network", "Fedora network health: Internet, gateway, Wi-Fi, addresses and VPN state.", 180, 60, 2),
    KumaMonitorSpec("services", "Fedora Services", "Fedora systemd health: essential services, failures, recoveries and restart loops.", 180, 60, 2),
    KumaMonitorSpec("software", "Fedora Software", "Fedora software health: package transactions, pending updates and inventory changes.", 5400, 900, 2),
)

CANONICAL_ORACLE_SSH_HELPER = (OPERATOR_HOME / "projects/vm_oracle/scripts/oracle_ssh.sh")
CANONICAL_KUMA_CONTAINER = "uptime-kuma"


def _remote_output(command: str, *, ssh_helper: Path = CANONICAL_ORACLE_SSH_HELPER) -> str:
    if not ssh_helper.is_file() or not os.access(ssh_helper, os.X_OK):
        raise RuntimeError(f"canonical Oracle SSH helper is unavailable: {ssh_helper}")
    result = subprocess.run(
        [str(ssh_helper), command],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False,
    )
    if result.returncode:
        detail = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "remote command failed"
        raise RuntimeError(f"cannot inspect the authoritative Kuma runtime: {detail}")
    return result.stdout.strip()


def runtime_descriptor() -> dict[str, str]:
    """Resolve non-secret Kuma paths from the live Docker runtime on Oracle."""
    mounts = json.loads(
        _remote_output(
            "sudo -n docker inspect uptime-kuma --format '{{json .Mounts}}'"
        )
    )
    labels = json.loads(
        _remote_output(
            "sudo -n docker inspect uptime-kuma --format '{{json .Config.Labels}}'"
        )
    )
    identity = _remote_output(
        "sudo -n docker inspect uptime-kuma --format '{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.State.Status}}'"
    ).split("|", 3)
    if len(identity) != 4 or identity[3] != "running":
        raise RuntimeError("authoritative Kuma container is not running")
    data_mounts = [
        item
        for item in mounts
        if item.get("Destination") == "/app/data"
        and item.get("Type") == "bind"
        and item.get("RW") is True
    ]
    if len(data_mounts) != 1:
        raise RuntimeError("authoritative Kuma /app/data bind mount is missing or ambiguous")
    data_directory = Path(str(data_mounts[0].get("Source") or ""))
    if not data_directory.is_absolute():
        raise RuntimeError("authoritative Kuma data mount is not an absolute host path")
    database_path = data_directory / "kuma.db"
    compose_directory = str(labels.get("com.docker.compose.project.working_dir") or "")
    # A restored container can retain the source backup's Compose label.  The
    # canonical deployed layout is anchored by the authoritative /app/data bind.
    if data_directory == Path("/opt/uptime-kuma/data"):
        compose_directory = str(data_directory.parent)
    if not compose_directory.startswith("/"):
        raise RuntimeError("authoritative Kuma Compose working directory is unavailable")
    return {
        "ssh_helper": str(CANONICAL_ORACLE_SSH_HELPER),
        "runtime": "docker",
        "instance": identity[1].removeprefix("/"),
        "container_id": identity[0],
        "image": identity[2],
        "status": identity[3],
        "compose_directory": compose_directory,
        "data_directory": str(data_directory),
        "database_path": str(database_path),
        "backup_directory": str(data_directory),
        "backup_path_template": str(database_path) + ".backup-<UTC_TIMESTAMP>",
    }



_LEVELDB_LOG_BLOCK_SIZE = 32_768
_LEVELDB_LOG_HEADER_SIZE = 7


def _varint(data: bytes, position: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for _ in range(10):
        if position >= len(data):
            raise ValueError("truncated varint")
        byte = data[position]
        position += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, position
        shift += 7
    raise ValueError("invalid varint")


def _block_entries(data: bytes) -> Iterable[tuple[bytes, bytes]]:
    if len(data) < 4:
        return
    restart_count = int.from_bytes(data[-4:], "little")
    entries_end = len(data) - 4 * (restart_count + 1)
    position = 0
    previous = b""
    while 0 <= position < entries_end:
        try:
            shared, position = _varint(data, position)
            non_shared, position = _varint(data, position)
            value_length, position = _varint(data, position)
        except ValueError:
            return
        if shared > len(previous) or position + non_shared + value_length > entries_end:
            return
        key = previous[:shared] + data[position : position + non_shared]
        position += non_shared
        value = data[position : position + value_length]
        position += value_length
        previous = key
        yield key, value


def _read_block(file_data: bytes, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0 or offset + size + 5 > len(file_data):
        raise ValueError("invalid LevelDB block")
    raw = file_data[offset : offset + size]
    compression = file_data[offset + size]
    if compression == 0:
        return raw
    if compression == 1:
        try:
            import snappy
        except ImportError as exc:
            raise RuntimeError("python3-snappy is required to read the Chrome session") from exc
        return snappy.decompress(raw)
    raise ValueError("unsupported LevelDB compression")


def _block_handle(data: bytes) -> tuple[int, int]:
    offset, position = _varint(data, 0)
    size, _ = _varint(data, position)
    return offset, size


def _decode_local_storage(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        return raw[1:].decode("utf-16-le" if raw[0] == 0 else "utf-8")
    except (UnicodeDecodeError, IndexError):
        return ""


def _length_prefixed(data: bytes, position: int) -> tuple[bytes, int]:
    length, position = _varint(data, position)
    end = position + length
    if end > len(data):
        raise ValueError("truncated length-prefixed value")
    return data[position:end], end


def _log_records(data: bytes) -> Iterable[bytes]:
    """Yield logical records from a LevelDB WAL without requiring CRC32C."""
    position = 0
    pending = bytearray()
    while position < len(data):
        block_remaining = _LEVELDB_LOG_BLOCK_SIZE - (position % _LEVELDB_LOG_BLOCK_SIZE)
        if block_remaining < _LEVELDB_LOG_HEADER_SIZE:
            position += block_remaining
            pending.clear()
            continue
        if position + _LEVELDB_LOG_HEADER_SIZE > len(data):
            return
        header = data[position : position + _LEVELDB_LOG_HEADER_SIZE]
        length = int.from_bytes(header[4:6], "little")
        record_type = header[6]
        position += _LEVELDB_LOG_HEADER_SIZE
        payload_capacity = block_remaining - _LEVELDB_LOG_HEADER_SIZE
        if length == 0 and record_type == 0:
            position += payload_capacity
            pending.clear()
            continue
        if length > payload_capacity or position + length > len(data):
            position += max(0, payload_capacity)
            pending.clear()
            continue
        fragment = data[position : position + length]
        position += length
        if record_type == 1:  # FULL
            pending.clear()
            yield fragment
        elif record_type == 2:  # FIRST
            pending = bytearray(fragment)
        elif record_type == 3 and pending:  # MIDDLE
            pending.extend(fragment)
        elif record_type == 4 and pending:  # LAST
            pending.extend(fragment)
            yield bytes(pending)
            pending.clear()
        else:
            pending.clear()


def _write_batch_entries(data: bytes) -> Iterable[tuple[bytes, bytes, int, int]]:
    """Yield key, value, sequence and record type from a LevelDB WriteBatch."""
    if len(data) < 12:
        return
    sequence = int.from_bytes(data[:8], "little")
    count = int.from_bytes(data[8:12], "little")
    position = 12
    for index in range(count):
        if position >= len(data):
            return
        record_type = data[position]
        position += 1
        try:
            key, position = _length_prefixed(data, position)
            if record_type == 1:
                value, position = _length_prefixed(data, position)
            elif record_type == 0:
                value = b""
            else:
                return
        except ValueError:
            return
        yield key, value, sequence + index, record_type


def _local_storage_leveldb(profile: str | Path) -> Path:
    profile_path = Path(profile).expanduser()
    direct = profile_path / "Local Storage/leveldb"
    if direct.is_dir():
        return direct
    return profile_path / "Default/Local Storage/leveldb"


def _remember_local_storage_record(
    latest: dict[str, tuple[int, int, bytes]],
    prefix: bytes,
    user_key: bytes,
    value: bytes,
    sequence: int,
    record_type: int,
) -> None:
    if not user_key.startswith(prefix):
        return
    key = _decode_local_storage(user_key[len(prefix) :])
    if key and (key not in latest or sequence > latest[key][0]):
        latest[key] = (sequence, record_type, value)


def recover_chrome_session_token(profile: str | Path, origin: str) -> str:
    """Recover the newest Kuma JWT from Chrome LevelDB tables and active WAL."""
    leveldb = _local_storage_leveldb(profile)
    prefix = b"_" + origin.rstrip("/").encode("utf-8") + b"\x00"
    latest: dict[str, tuple[int, int, bytes]] = {}
    for path in leveldb.glob("*.ldb"):
        try:
            file_data = path.read_bytes()
            footer = file_data[-48:]
            _, position = _varint(footer, 0)
            _, position = _varint(footer, position)
            index_offset, position = _varint(footer, position)
            index_size, _ = _varint(footer, position)
            index = _read_block(file_data, index_offset, index_size)
        except (OSError, ValueError, RuntimeError):
            continue
        for _, index_value in _block_entries(index) or ():
            try:
                offset, size = _block_handle(index_value)
                block = _read_block(file_data, offset, size)
            except (ValueError, RuntimeError):
                continue
            for internal_key, value in _block_entries(block) or ():
                if len(internal_key) < 8:
                    continue
                user_key = internal_key[:-8]
                tag = int.from_bytes(internal_key[-8:], "little")
                _remember_local_storage_record(
                    latest,
                    prefix,
                    user_key,
                    value,
                    tag >> 8,
                    tag & 255,
                )
    for path in leveldb.glob("*.log"):
        try:
            file_data = path.read_bytes()
        except OSError:
            continue
        for record in _log_records(file_data) or ():
            for user_key, value, sequence, record_type in _write_batch_entries(record) or ():
                _remember_local_storage_record(
                    latest,
                    prefix,
                    user_key,
                    value,
                    sequence,
                    record_type,
                )
    token_record = latest.get("token")
    token = _decode_local_storage(token_record[2]) if token_record and token_record[1] == 1 else ""
    if len(token) < 40 or len(token) > 4096:
        raise RuntimeError("authenticated Kuma session is not available in the Chrome profile")
    return token


def _login_with_chrome_session(client: Any, chrome_profile: str | Path, base_url: str) -> None:
    """Authenticate once, retrying only if Chrome contains a genuinely newer token."""
    token = recover_chrome_session_token(chrome_profile, base_url)
    try:
        for attempt in range(2):
            try:
                login = client.call("loginByToken", token, timeout=30)
            except Exception:
                login = None
            if isinstance(login, Mapping) and login.get("ok"):
                return
            if attempt == 0:
                refreshed = recover_chrome_session_token(chrome_profile, base_url)
                if secrets.compare_digest(refreshed, token):
                    break
                token = refreshed
        raise RuntimeError("Kuma rejected the authenticated Chrome session")
    finally:
        token = ""


def _monitor_payload(
    spec: KumaMonitorSpec,
    token: str,
    notification_ids: Mapping[str, bool],
    *,
    upside_down: bool = False,
) -> dict[str, Any]:
    return {
        "active": True,
        "type": "push",
        "name": spec.name,
        "description": spec.description,
        "parent": None,
        "url": "https://",
        "method": "GET",
        "protocol": None,
        "location": "world",
        "interval": spec.interval,
        "retryInterval": spec.retry_interval,
        "resendInterval": 0,
        "maxretries": spec.max_retries,
        "timeout": spec.timeout,
        "retryOnlyOnStatusCodeFailure": False,
        "notificationIDList": dict(notification_ids),
        "ignoreTls": False,
        "upsideDown": upside_down,
        "expiryNotification": False,
        "domainExpiryNotification": False,
        "maxredirects": 10,
        "accepted_statuscodes": ["200-299"],
        "saveResponse": False,
        "saveErrorResponse": True,
        "responseMaxLength": 1024,
        "dns_resolve_type": "A",
        "dns_resolve_server": "",
        "docker_container": "",
        "docker_host": None,
        "proxyId": None,
        "kafkaProducerBrokers": [],
        "kafkaProducerSaslOptions": {"mechanism": "None"},
        "kafkaProducerSsl": False,
        "kafkaProducerAllowAutoTopicCreation": False,
        "rabbitmqNodes": [],
        "conditions": [],
        "pushToken": token,
    }


def _default_notifications(raw: object) -> dict[str, bool]:
    items = list(raw.values()) if isinstance(raw, Mapping) else list(raw) if isinstance(raw, list) else []
    selected: dict[str, bool] = {}
    for item in items:
        if not isinstance(item, Mapping) or not item.get("active", True):
            continue
        if item.get("isDefault") or item.get("is_default"):
            selected[str(item["id"])] = True
    return selected


def _write_credentials(path: Path, base_url: str, tokens: Mapping[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    urls = {key: f"{base_url.rstrip('/')}/api/push/{token}" for key, token in tokens.items()}
    if path.exists():
        with path.open("rb") as handle:
            previous = tomllib.load(handle).get("push", {})
        if not isinstance(previous, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in previous.items()
        ):
            raise ValueError("invalid existing Kuma credentials")
        urls = {**previous, **urls}
    lines = ["[push]"]
    for key in sorted(urls):
        lines.append(f"{key} = {json.dumps(urls[key])}")
    lines.extend(("", "[transport]", f"allow_insecure_http = {'true' if urlsplit(base_url).scheme == 'http' else 'false'}", ""))
    descriptor, temporary = tempfile.mkstemp(prefix=".uptime-kuma-", suffix=".toml", dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        Path(temporary).unlink(missing_ok=True)
        raise


def _monitor_upside_down(current: Mapping[str, Any] | None) -> bool:
    """Preserve an existing Kuma inversion flag when reconciling monitors."""
    if not isinstance(current, Mapping):
        return False
    return bool(current.get("upsideDown", current.get("upside_down", False)))


def configure_push_monitors(
    *,
    base_url: str,
    chrome_profile: str | Path,
    credentials_path: str | Path,
    specs: Iterable[KumaMonitorSpec] = DEFAULT_MONITORS,
) -> dict[str, Any]:
    """Create/reuse a small exact-name monitor set and write root-only endpoints."""
    if urlsplit(base_url).scheme not in {"http", "https"}:
        raise ValueError("Kuma base URL must use HTTP or HTTPS")
    specs = tuple(specs)
    try:
        import socketio
    except ImportError as exc:
        raise RuntimeError("python3-socketio is required for Kuma configuration") from exc

    monitor_list: dict[str, dict[str, Any]] = {}
    notification_list: object = []
    monitor_ready = threading.Event()
    notification_ready = threading.Event()
    client = socketio.Client(logger=False, engineio_logger=False, reconnection=False, request_timeout=10)

    @client.on("monitorList")
    def receive_monitors(data: object) -> None:
        monitor_list.clear()
        if isinstance(data, Mapping):
            monitor_list.update({str(key): dict(value) for key, value in data.items() if isinstance(value, Mapping)})
        monitor_ready.set()

    @client.on("notificationList")
    def receive_notifications(data: object) -> None:
        nonlocal notification_list
        notification_list = data
        notification_ready.set()

    created: list[dict[str, Any]] = []
    reused: list[dict[str, Any]] = []
    tokens: dict[str, str] = {}
    try:
        client.connect(base_url, transports=["polling"], wait_timeout=20)
        _login_with_chrome_session(client, chrome_profile, base_url)
        monitor_ready.wait(5)
        client.call("getMonitorList", timeout=15)
        monitor_ready.wait(10)
        notification_ready.wait(5)
        notifications = _default_notifications(notification_list)

        for spec in specs:
            matches = [(monitor_id, item) for monitor_id, item in monitor_list.items() if item.get("name") == spec.name]
            if len(matches) > 1:
                raise RuntimeError(f"duplicate Kuma monitor name: {spec.name}")
            if matches:
                monitor_id, existing = matches[0]
                if existing.get("type") != "push" or not existing.get("pushToken"):
                    raise RuntimeError(f"existing Kuma monitor is not reusable push type: {spec.name}")
                existing_token = str(existing["pushToken"])
                details = client.call("getMonitor", int(monitor_id), timeout=15)
                current = details.get("monitor") if isinstance(details, Mapping) else None
                current_notifications = current.get("notificationIDList", {}) if isinstance(current, Mapping) else {}
                payload = _monitor_payload(
                    spec,
                    existing_token,
                    current_notifications or notifications,
                    upside_down=_monitor_upside_down(current),
                )
                payload["id"] = int(monitor_id)
                edited = client.call("editMonitor", payload, timeout=20)
                if not isinstance(edited, Mapping) or not edited.get("ok"):
                    raise RuntimeError(f"Kuma failed to update monitor: {spec.name}")
                tokens[spec.key] = existing_token
                reused.append({"id": int(monitor_id), "name": spec.name})
                continue
            push_token = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))
            response = client.call("add", _monitor_payload(spec, push_token, notifications), timeout=20)
            if not isinstance(response, Mapping) or not response.get("ok"):
                raise RuntimeError(f"Kuma failed to create monitor: {spec.name}")
            monitor_id = int(response["monitorID"])
            tokens[spec.key] = push_token
            created.append({"id": monitor_id, "name": spec.name})

        _write_credentials(Path(credentials_path), base_url, tokens)
        monitor_ready.clear()
        client.call("getMonitorList", timeout=15)
        monitor_ready.wait(10)
        verified = [
            {"id": int(monitor_id), "name": item.get("name"), "active": bool(item.get("active")), "type": item.get("type")}
            for monitor_id, item in monitor_list.items()
            if item.get("name") in {spec.name for spec in specs}
        ]
        if len(verified) != len(specs) or not all(item["active"] and item["type"] == "push" for item in verified):
            raise RuntimeError("Kuma monitor verification failed after provisioning")
        return {
            "created": created,
            "reused": reused,
            "verified": sorted(verified, key=lambda item: item["id"]),
            "default_notifications_bound": bool(notifications),
            "credentials_path": str(credentials_path),
            "transport_secure": urlsplit(base_url).scheme == "https",
        }
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError(f"Kuma administration API failed: {exc.__class__.__name__}") from None
    finally:
        if client.connected:
            client.disconnect()


__all__ = [
    "DEFAULT_MONITORS",
    "KumaMonitorSpec",
    "configure_push_monitors",
    "recover_chrome_session_token",
]
