"""Private GNOME notification history, imported by the existing minute collector."""
from __future__ import annotations

import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS desktop_notifications (
        event_id TEXT PRIMARY KEY NOT NULL,
        notification_id TEXT NOT NULL,
        event_type TEXT NOT NULL CHECK(event_type IN ('received','updated','dismissed')),
        timestamp_utc TEXT NOT NULL,
        timestamp_local TEXT NOT NULL,
        application TEXT NOT NULL,
        app_id TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        urgency INTEGER NOT NULL CHECK(urgency BETWEEN 0 AND 3),
        transient INTEGER NOT NULL CHECK(transient IN (0,1)),
        resident INTEGER NOT NULL CHECK(resident IN (0,1)),
        dismissed_at_utc TEXT,
        dismiss_reason INTEGER,
        truncated INTEGER NOT NULL CHECK(truncated IN (0,1))
    )""",
    "CREATE INDEX IF NOT EXISTS idx_desktop_notifications_time ON desktop_notifications(timestamp_utc)",
    "CREATE INDEX IF NOT EXISTS idx_desktop_notifications_id ON desktop_notifications(notification_id,timestamp_utc)",
)

MAX_BYTES = 512 * 1024
MAX_BATCH = 128
MAX_BATCH_BYTES = 2 * 1024 * 1024
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_NAME = re.compile(r"[0-9]{13}-(" + _UUID + r")\.json")
_ID = re.compile(_UUID)


def _row(raw: bytes, filename: str, db) -> tuple:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("invalid notification record")
    match = _NAME.fullmatch(filename)
    if not match or data.get("event_id") != match.group(1):
        raise ValueError("invalid event identity")
    notification_id = data.get("notification_id")
    if not isinstance(notification_id, str) or not _ID.fullmatch(notification_id):
        raise ValueError("invalid notification identity")
    event_type = data.get("event_type")
    if event_type not in ("received", "updated", "dismissed"):
        raise ValueError("invalid event type")
    timestamp = data.get("timestamp_ms")
    if type(timestamp) is not int or not 0 <= timestamp < 10**13:
        raise ValueError("invalid timestamp")
    if filename[:13] != f"{timestamp:013d}":
        raise ValueError("timestamp mismatch")
    utc, local = db._timestamps(datetime.fromtimestamp(timestamp / 1000, timezone.utc))
    fields = []
    for key, limit in (("application", 1024), ("app_id", 1024), ("title", 4096), ("body", 50000)):
        value = data.get(key)
        if not isinstance(value, str) or len(value) > limit:
            raise ValueError("invalid text field")
        value.encode("utf-8")
        fields.append(value)
    urgency = data.get("urgency")
    if type(urgency) is not int or not 0 <= urgency <= 3:
        raise ValueError("invalid urgency")
    flags = [data.get(key) for key in ("transient", "resident", "truncated")]
    if any(type(value) is not bool for value in flags):
        raise ValueError("invalid flag")
    reason = data.get("dismiss_reason")
    if event_type == "dismissed":
        if type(reason) is not int or not 0 <= reason <= 2**32-1:
            raise ValueError("invalid dismiss reason")
    elif reason is not None:
        raise ValueError("unexpected dismiss reason")
    return (match.group(1), notification_id, event_type, utc, local, *fields, urgency,
            int(flags[0]), int(flags[1]), utc if event_type == "dismissed" else None,
            reason, int(flags[2]))


def _read_record(directory: int, name: str) -> bytes:
    # Never follow user-supplied links, open devices/FIFOs, or read unbounded files.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_mode & 0o077 or info.st_size > MAX_BYTES):
            raise ValueError("unsafe notification file")
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("oversized notification file")
        return raw
    finally:
        os.close(fd)


def import_inbox(db, inbox: Path | None = None) -> dict[str, int]:
    """Insert a bounded batch atomically; remove files only after commit."""
    counts = {"inserted": 0, "duplicates": 0, "rejected": 0}
    if inbox is None:
        if str(db.path) == ":memory:":
            return counts
        inbox = db.path.parent / "desktop-inbox"
    try:
        directory = os.open(inbox, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return counts
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o007:
            raise PermissionError("unsafe desktop inbox")
        rows, names, size = [], [], 0
        with os.scandir(directory) as entries:
            for entry in entries:
                name = entry.name
                if not _NAME.fullmatch(name):
                    continue
                try:
                    raw = _read_record(directory, name)
                    row = _row(raw, name, db)
                except (ValueError, TypeError, UnicodeError, OverflowError, OSError):
                    # An invalid file must not block other notifications. No contents in logs.
                    try:
                        os.rename(name, name + ".rejected", src_dir_fd=directory, dst_dir_fd=directory)
                    except FileNotFoundError:
                        pass
                    counts["rejected"] += 1
                else:
                    rows.append(row)
                    names.append(name)
                    size += len(raw)
                if len(rows) + counts["rejected"] >= MAX_BATCH or size >= MAX_BATCH_BYTES:
                    break
        if rows:
            with db._transaction() as connection:
                for row in rows:
                    inserted = connection.execute(
                        """INSERT INTO desktop_notifications VALUES
                        (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING""", row
                    ).rowcount
                    counts["inserted" if inserted else "duplicates"] += 1
            for name in names:
                try:
                    os.unlink(name, dir_fd=directory)
                except FileNotFoundError:
                    pass
        return counts
    finally:
        os.close(directory)
