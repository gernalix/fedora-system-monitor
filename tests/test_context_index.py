from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from fedora_system_monitor.capsules.context_index import (
    ContextIndexError,
    build_context_window,
    build_incident_bundle,
    latest_incident,
    sync_context_index,
)


class ContextIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "monitor.sqlite3"
        self.aw = self.root / "activity-watch-data"
        self.out = self.root / "fedora-context-data"
        self._make_database()
        self._make_activitywatch()
        self.db.chmod(0o600)
        self.aw.chmod(0o700)
        for item in self.aw.rglob("*"):
            item.chmod(0o700 if item.is_dir() else 0o600)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _make_database(self) -> None:
        connection = sqlite3.connect(self.db)
        connection.executescript(
            """
            CREATE TABLE events (
                id INTEGER PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                category TEXT NOT NULL,
                name TEXT NOT NULL,
                value REAL,
                unit TEXT,
                severity TEXT NOT NULL,
                source TEXT NOT NULL,
                device_id TEXT,
                details_json TEXT NOT NULL,
                outcome TEXT NOT NULL,
                error_message TEXT,
                occurrence_count INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                category TEXT NOT NULL,
                name TEXT NOT NULL,
                value REAL,
                unit TEXT,
                severity TEXT NOT NULL,
                source TEXT NOT NULL,
                device_id TEXT,
                details_json TEXT NOT NULL,
                outcome TEXT NOT NULL,
                error_message TEXT,
                occurrence_count INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL,
                first_seen_utc TEXT NOT NULL,
                last_seen_utc TEXT NOT NULL,
                recovered_at_utc TEXT
            );
            CREATE TABLE periodic_metrics (
                id INTEGER PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                category TEXT NOT NULL,
                name TEXT NOT NULL,
                value REAL,
                unit TEXT,
                severity TEXT NOT NULL,
                source TEXT NOT NULL,
                device_id TEXT,
                details_json TEXT NOT NULL,
                outcome TEXT NOT NULL,
                error_message TEXT
            );
            """
        )
        connection.execute(
            """
            INSERT INTO events
            (timestamp_utc,category,name,severity,source,device_id,details_json,outcome,error_message)
            VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (
                "2026-09-19T20:59:29.000000Z",
                "graphics",
                "desktop_compositor_failure",
                "critical",
                "gnome-shell",
                "desktop-compositor",
                json.dumps(
                    {
                        "incident_id": "gfx-test-1",
                        "incident_type": "desktop_compositor_failure",
                        "trigger": "gnome_shell_coredump",
                    },
                    separators=(",", ":"),
                ),
                "failed",
                "desktop compositor failure",
            ),
        )
        connection.execute(
            """
            INSERT INTO periodic_metrics
            (timestamp_utc,category,name,value,unit,severity,source,device_id,details_json,outcome)
            VALUES (?,?,?,?,?,?,?,?,?,?)
            """,
            (
                "2026-09-19T20:59:00.000000Z",
                "memory",
                "memory.used_percent",
                87.0,
                "percent",
                "info",
                "minute",
                "host",
                "{}",
                "ok",
            ),
        )
        connection.commit()
        connection.close()

    def _make_activitywatch(self) -> None:
        metadata = {
            "buckets": {
                "aw-watcher-window_fedora": {
                    "id": "aw-watcher-window_fedora",
                    "storage_key": "aw-watcher-window_fedora",
                    "type": "currentwindow",
                    "hostname": "fedora",
                },
                "aw-watcher-afk_fedora": {
                    "id": "aw-watcher-afk_fedora",
                    "storage_key": "aw-watcher-afk_fedora",
                    "type": "afkstatus",
                    "hostname": "fedora",
                },
            }
        }
        path = self.aw / "metadata" / "buckets.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(metadata), encoding="utf-8")
        window = self.aw / "buckets" / "aw-watcher-window_fedora" / "2026" / "09" / "2026-09-19.jsonl"
        window.parent.mkdir(parents=True)
        window.write_text(
            json.dumps(
                {
                    "timestamp": "2026-09-19T20:58:54.000000Z",
                    "duration": 60,
                    "data": {
                        "app": "google-chrome",
                        "title": "ChatGPT https://example.invalid/private",
                        "url": "https://example.invalid/private",
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        afk = self.aw / "buckets" / "aw-watcher-afk_fedora" / "2026" / "09" / "2026-09-19.jsonl"
        afk.parent.mkdir(parents=True)
        afk.write_text(
            json.dumps(
                {
                    "timestamp": "2026-09-19T20:58:00.000000Z",
                    "duration": 180,
                    "data": {"status": "not-afk"},
                }
            )
            + "\n",
            encoding="utf-8",
        )

    def test_window_correlates_sources_without_raw_url(self) -> None:
        result = build_context_window(
            self.db,
            self.aw,
            center="2026-09-19T20:59:29Z",
            before_minutes=2,
            after_minutes=1,
        )
        self.assertEqual("fedora-system-monitor.context-window.v1", result["schema"])
        self.assertGreaterEqual(result["counts"]["fedora_system_monitor"], 2)
        self.assertGreaterEqual(result["counts"]["activitywatch"], 2)
        chrome = next(
            row for row in result["timeline"]
            if row["source"] == "activitywatch" and row["details"].get("app") == "google-chrome"
        )
        self.assertEqual("ChatGPT [REDACTED_URL]", chrome["details"]["title"])
        self.assertNotIn("url", chrome["details"])
        self.assertNotIn("https://", json.dumps(result))

    def test_incident_bundle_and_latest(self) -> None:
        latest = latest_incident(self.db, incident_type="graphics")
        self.assertEqual("gfx-test-1", latest["incident_id"])
        bundle = build_incident_bundle(
            self.db,
            self.aw,
            "gfx-test-1",
            before_minutes=2,
            after_minutes=1,
        )
        self.assertEqual("fedora-system-monitor.incident-bundle.v1", bundle["schema"])
        self.assertEqual("gfx-test-1", bundle["incident_id"])
        self.assertTrue(any(row["source"] == "activitywatch" for row in bundle["timeline"]))

    def test_sync_writes_daily_timeline_summary_and_incident_bundle(self) -> None:
        fake_now = datetime(2026, 9, 19, 21, 1, 0, tzinfo=timezone.utc)
        with patch("fedora_system_monitor.capsules.context_index._now", return_value=fake_now):
            result = sync_context_index(
                self.db,
                self.aw,
                self.out,
                since_minutes=5,
                incident_before_minutes=2,
                incident_after_minutes=1,
                publish_git=False,
            )
        self.assertTrue(result["ok"])
        self.assertTrue((self.out / "metadata" / "last-sync.json").exists())
        self.assertTrue((self.out / "metadata" / "sources.json").exists())
        self.assertTrue((self.out / "timeline" / "2026" / "09" / "2026-09-19.jsonl").exists())
        self.assertTrue((self.out / "summaries" / "2026-09-19.json").exists())
        self.assertTrue((self.out / "incidents" / "gfx-test-1.json").exists())
        timeline = self.out / "timeline" / "2026" / "09" / "2026-09-19.jsonl"
        with timeline.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({
                "record_id": "stale-url", "timestamp_utc": "2026-09-19T10:00:00Z",
                "details": {"title": "https://example.invalid/stale"},
            }) + "\n")
        with patch("fedora_system_monitor.capsules.context_index._now", return_value=fake_now):
            sync_context_index(self.db, self.aw, self.out, since_minutes=5, publish_git=False)
        self.assertNotIn("https://", timeline.read_text(encoding="utf-8"))


    def test_refuse_all_publication_including_legacy_options(self) -> None:
        with patch("subprocess.run", side_effect=AssertionError("unexpected process")):
            with self.assertRaises(ContextIndexError):
                sync_context_index(self.db, self.aw, self.out, publish_git=True, git_remote="demo")
        self.assertFalse(self.out.exists())

    def test_private_modes_and_resumable_legacy_options(self) -> None:
        result = sync_context_index(self.db, self.aw, self.out, git_remote="unused")
        self.assertFalse(result["git_published"])
        self.assertFalse(result["git_changed"])
        self.assertNotIn(str(self.root), json.dumps(result))
        for item in (self.out, *self.out.rglob("*")):
            self.assertEqual(item.stat().st_mode & 0o777, 0o700 if item.is_dir() else 0o600)
        (self.out / "metadata").chmod(0o750)
        sync_context_index(self.db, self.aw, self.out)
        self.assertEqual((self.out / "metadata").stat().st_mode & 0o777, 0o700)

    def test_git_ancestors_bare_repositories_and_overlaps(self) -> None:
        repo = self.root / "code"
        repo.mkdir()
        (repo / ".git").write_text("gitdir: other")
        bare = self.root / "bare"
        (bare / "objects").mkdir(parents=True)
        (bare / "HEAD").write_text("ref: refs/heads/main")
        for path in (repo / "private", bare / "data", self.aw, self.aw / "new", self.root):
            with self.subTest(path=path.name), self.assertRaises(ContextIndexError):
                sync_context_index(self.db, self.aw, path)
        (self.aw / ".git").mkdir()
        with self.assertRaises(ContextIndexError):
            sync_context_index(self.db, self.aw, self.out)
        self.assertFalse(self.out.exists())

    def test_symlinks_hardlinks_and_unsafe_input_modes_are_rejected(self) -> None:
        self.out.mkdir(mode=0o700)
        link = self.out / "metadata"
        link.symlink_to(self.aw, target_is_directory=True)
        with self.assertRaises(ContextIndexError):
            sync_context_index(self.db, self.aw, self.out)
        self.assertFalse((self.aw / "last-sync.json").exists())
        link.unlink()
        meta = self.aw / "metadata" / "buckets.json"
        linked = self.root / "linked"
        linked.hardlink_to(meta)
        with self.assertRaises(ContextIndexError):
            sync_context_index(self.db, self.aw, self.out)
        linked.unlink()
        meta.chmod(0o644)
        with self.assertRaises(ContextIndexError):
            sync_context_index(self.db, self.aw, self.out)
        meta.rename(linked)
        meta.symlink_to(linked)
        with self.assertRaises(ContextIndexError):
            sync_context_index(self.db, self.aw, self.out)

    def test_bucket_and_incident_keys_cannot_escape(self) -> None:
        meta = self.aw / "metadata" / "buckets.json"
        document = json.loads(meta.read_text())
        for unsafe in ("..", "/tmp", "a/b", ".git"):
            with self.subTest(key=unsafe):
                next(iter(document["buckets"].values()))["storage_key"] = unsafe
                meta.write_text(json.dumps(document))
                with self.assertRaises(ContextIndexError):
                    sync_context_index(self.db, self.aw, self.out)
        with patch("fedora_system_monitor.capsules.context_index.activity_records", return_value=[]), \
                patch("fedora_system_monitor.capsules.context_index._incident_ids_in_records",
                      return_value=["../outside"]), self.assertRaises(ContextIndexError):
            sync_context_index(self.db, self.aw, self.out)
        self.assertFalse((self.out / "outside.json").exists())

    def test_uncheckpointed_monitor_rows_are_visible(self) -> None:
        from contextlib import closing
        with closing(sqlite3.connect(self.db)) as writer:
            self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            writer.execute("UPDATE events SET details_json = ?", ('{"incident_id":"gfx-synthetic","incident_type":"desktop_compositor_failure"}',))
            writer.commit()
            self.assertEqual(latest_incident(self.db, incident_type="graphics")["incident_id"], "gfx-synthetic")


if __name__ == "__main__":
    unittest.main()
