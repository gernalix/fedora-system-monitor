from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import unittest
from uuid import uuid4

from fedora_system_monitor.capsules.database import Database, SCHEMA_VERSION
from fedora_system_monitor.capsules.desktop_notifications import import_inbox


class DesktopNotificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inbox = self.root / "desktop-inbox"
        self.inbox.mkdir(mode=0o700)
        self.db = Database(self.root / "test.sqlite3")
        self.addCleanup(self.db.close)

    def put(self, **overrides):
        data = dict(event_id=str(uuid4()), notification_id=str(uuid4()),
                    event_type="received", timestamp_ms=1796184000000,
                    application="Test", app_id="test.desktop", title="A",
                    body="Line one\nLine two \u00e0", urgency=3, transient=False,
                    resident=True, truncated=False, dismiss_reason=None)
        data.update(overrides)
        filename = f'{data["timestamp_ms"]:013d}-{data["event_id"]}.json'
        path = self.inbox / filename
        path.write_text(json.dumps(data))
        path.chmod(0o600)
        return path, data

    def test_import_retry_and_lifecycle(self):
        path, original = self.put()
        contents = path.read_bytes()
        self.assertEqual(import_inbox(self.db)["inserted"], 1)
        self.assertFalse(path.exists())
        path.write_bytes(contents)
        path.chmod(0o600)
        self.assertEqual(import_inbox(self.db)["duplicates"], 1)
        self.put(notification_id=original["notification_id"], event_type="updated", body="New")
        self.put(notification_id=original["notification_id"], event_type="dismissed", dismiss_reason=2)
        self.assertEqual(import_inbox(self.db)["inserted"], 2)
        rows = self.db.query("SELECT * FROM desktop_notifications")
        self.assertEqual(len(rows), 3)
        received = next(row for row in rows if row["event_type"] == "received")
        closed = next(row for row in rows if row["event_type"] == "dismissed")
        self.assertEqual(received["body"], original["body"])
        self.assertEqual(received["urgency"], 3)
        self.assertEqual(closed["dismiss_reason"], 2)
        self.assertEqual(closed["dismissed_at_utc"], closed["timestamp_utc"])
        self.assertEqual(self.db.schema_version, SCHEMA_VERSION)

    def test_reject_unsafe_and_invalid_without_disclosing_text(self):
        invalid, _ = self.put(urgency=90)
        unsafe, _ = self.put()
        unsafe.chmod(0o644)
        secret = self.root / "other-file"
        secret.write_text("not a notification")
        symlink = self.inbox / f"1796184000000-{uuid4()}.json"
        symlink.symlink_to(secret)
        valid, _ = self.put()
        self.assertEqual(import_inbox(self.db), {"inserted": 1, "duplicates": 0, "rejected": 3})
        self.assertFalse(valid.exists())
        self.assertTrue(secret.exists())
        for path in (invalid, unsafe, symlink):
            self.assertTrue(os.path.lexists(str(path) + ".rejected"))
        self.assertEqual(self.db.query("SELECT COUNT(*) AS n FROM desktop_notifications")[0]["n"], 1)

    def test_missing_inbox_and_in_memory_database(self):
        self.assertEqual(import_inbox(self.db, self.root / "missing")["inserted"], 0)
        with Database(":memory:") as db:
            self.assertEqual(import_inbox(db)["inserted"], 0)

    def test_v7_upgrade_preserves_existing_data(self):
        self.db.insert_events({"name": "existing", "category": "test"})
        with self.db._transaction() as connection:
            connection.execute("DROP TABLE desktop_notifications")
            connection.execute("DELETE FROM schema_versions WHERE version=8")
        self.assertEqual(self.db.initialize(), 8)
        self.assertEqual(self.db.query("SELECT name FROM events"), [{"name": "existing"}])
        self.assertTrue(self.db.check_indexes()["ok"])
