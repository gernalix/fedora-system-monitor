from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import tempfile
from pathlib import Path
import unittest
from unittest import mock

from fedora_system_monitor.capsules.notifications import NotificationResult
from fedora_system_monitor.capsules.service_health import (
    send_service_heartbeats,
    service_monitor_key,
    service_monitor_spec,
)


class _DB:
    def __init__(self, rows):
        self.rows = rows

    def query(self, sql, parameters=()):
        self.sql = sql
        self.parameters = parameters
        return list(self.rows)


class ServiceHealthTests(unittest.TestCase):
    def test_latest_rows_keep_stale_units_and_skip_older_samples(self):
        from fedora_system_monitor.capsules.database import Database
        from fedora_system_monitor.capsules.service_health import _LATEST_SERVICES

        db = Database(":memory:")
        self.addCleanup(db.close)
        self.assertEqual(db.query(_LATEST_SERVICES), [])
        fixture = [
            ("user:job.service", 1), ("job.service", 1), (None, 1),
            ("user:job.service", 0), ("z.service", 0), ("job.service", 0),
        ]
        db.insert_metrics([{"category": "service", "name": "service.active", "value": value,
                            "device_id": unit} for unit, value in fixture], cadence_seconds=60)
        db.insert_metrics({"category": "service", "name": "other", "value": 1,
                           "device_id": "job.service"}, cadence_seconds=60)
        rows = db.query(_LATEST_SERVICES)
        self.assertEqual([(row["device_id"], row["value"]) for row in rows],
                         [("job.service", 0), ("user:job.service", 0), ("z.service", 0)])
        plan = " ".join(row["detail"] for row in db.query("EXPLAIN QUERY PLAN " + _LATEST_SERVICES))
        self.assertGreaterEqual(plan.count("idx_metrics_service_latest"), 3)
        self.assertNotIn("SCAN periodic_metrics", plan)

    def _push_activation(self, *, user=True, overrides=None, proof=None,
                         failed=False, stale=False, ok=True, policy=300):
        from fedora_system_monitor.capsules import service_health

        now = datetime(2026, 12, 14, 4, 0, tzinfo=timezone.utc)
        unit = "fixture.service"
        identity = "user:" + unit if user else unit
        details = dict(unit=unit, scope="user" if user else "system", type="oneshot",
                       active_state="activating", sub_state="start", load_state="loaded",
                       running_oneshot=True, result="success", restart_loop=False,
                       freshness_ok=False, freshness_seconds=300, last_success_age_seconds=310,
                       activation_sample_us=990_000_000)
        details.update(overrides or {})
        status = dict(Id=unit, LoadState="loaded", ActiveState="inactive", SubState="dead",
                      Type="oneshot", Result="success", ExecMainCode=1, ExecMainStatus=0, NRestarts=0,
                      ExecMainExitTimestampMonotonic=995_000_000, InactiveEnterTimestampMonotonic=996_000_000)
        status.update(proof or {})
        response = mock.Mock(ok=ok, stdout="\n".join(f"{k}={v}" for k, v in status.items()))
        row = {"device_id": identity, "value": 0, "details_json": json.dumps(details),
               "timestamp_utc": (now - timedelta(seconds=181 if stale else 8)).isoformat()}
        config = {"services": {"freshness_seconds": {identity: policy}}}
        with (
            mock.patch.object(service_health, "configured_push_keys", return_value={service_monitor_key(identity)}),
            mock.patch.object(service_health, "send_named_heartbeat") as send,
            mock.patch.object(service_health, "external", return_value=response) as system,
            mock.patch.object(service_health, "operator_external", return_value=response) as operator,
            mock.patch.object(service_health.time, "monotonic_ns", return_value=1_000_000_000_000),
        ):
            send_service_heartbeats(config, _DB([row]), now=now, collector_failed=failed)
        send.assert_called_once()
        query, unused = (operator, system) if user else (system, operator)
        unused.assert_not_called()
        if query.called:
            query.assert_called_once()
            args = query.call_args.args[1]
            self.assertEqual(args[-2:], ["--", unit])
            self.assertEqual("--user" in args, user)
            self.assertEqual(query.call_args.kwargs["timeout"], 2)
        self.assertEqual(json.loads(row["details_json"]), details)
        return send.call_args.kwargs, query.called

    def test_expired_activation_requires_new_same_manager_completion(self):
        for user in (True, False):
            with self.subTest(user=user):
                sent, checked = self._push_activation(user=user)
                self.assertTrue(checked)
                self.assertTrue(sent["healthy"])
                self.assertIn("success confirmed after sampling", sent["message"])
        post, _ = self._push_activation(overrides={"sub_state": "start-post"},
                                        proof={"ExecMainExitTimestampMonotonic": 985_000_000})
        self.assertTrue(post["healthy"])

    def test_completion_must_be_current_successful_and_unambiguous(self):
        for proof in (dict(Id="other.service"), dict(Type="simple"), dict(LoadState="masked"),
                      dict(ActiveState="activating"), dict(SubState="start"), dict(Result="timeout"),
                      dict(ExecMainCode=2), dict(ExecMainStatus=1), dict(NRestarts=1),
                      dict(ExecMainExitTimestampMonotonic=0), dict(ExecMainExitTimestampMonotonic="bad"),
                      dict(ExecMainExitTimestampMonotonic=980_000_000),
                      dict(InactiveEnterTimestampMonotonic=985_000_000),
                      dict(InactiveEnterTimestampMonotonic=1_100_000_000), dict(Unexpected="1")):
            with self.subTest(proof=proof):
                sent, checked = self._push_activation(proof=proof)
                self.assertTrue(checked)
                self.assertFalse(sent["healthy"])
        sent, _ = self._push_activation(ok=False)
        self.assertFalse(sent["healthy"])
        sent, _ = self._push_activation(overrides={"sub_state": "start-post"},
                                        proof={"ExecMainExitTimestampMonotonic": 699_000_000})
        self.assertFalse(sent["healthy"])

    def test_do_not_recheck_failed_or_untrusted_samples(self):
        for options in (dict(failed=True), dict(stale=True), dict(policy=600),
                        *[dict(overrides=changes) for changes in (
                            dict(result="failed"), dict(restart_loop=True), dict(unit="*.service"),
                            dict(scope="system"), dict(activation_sample_us=None),
                            dict(load_state="not-found"), dict(running_oneshot=False),
                            dict(sub_state="auto-restart"), dict(active_state="failed"))]):
            with self.subTest(options=options):
                sent, checked = self._push_activation(**options)
                self.assertFalse(sent["healthy"])
                self.assertFalse(checked)
        sent, checked = self._push_activation(overrides={"freshness_ok": True})
        self.assertTrue(sent["healthy"])
        self.assertFalse(checked)

    def test_concurrent_senders_share_one_vault_read_and_refresh_next_collection(self):
        from threading import Barrier
        from fedora_system_monitor.capsules import notifications
        identities = ('alpha.service', 'beta.service')
        keys = [service_monitor_key(name) for name in identities]
        now = datetime(2026, 11, 11, tzinfo=timezone.utc)
        rows = [{'device_id': name, 'timestamp_utc': now.isoformat(),
                 'value': 1, 'details_json': '{"active_state":"active","result":"success"}'}
                for name in identities]
        providers = [{'push': {key: f'https://example.test/{cycle}/{index}'
                              for index, key in enumerate(keys)}} for cycle in ('first', 'second')]
        barrier = Barrier(2)
        def push(url, **kwargs):
            barrier.wait(timeout=3)
            return True, 'delivered'
        with mock.patch.object(notifications, '_credentials_path', return_value=notifications._DEFAULT_KUMA_PATH), \
             mock.patch.object(notifications, '_vault_kuma_data', side_effect=providers) as vault, \
             mock.patch.object(notifications, '_push', side_effect=push) as transport:
            for cycle in range(2):
                with notifications.kuma_snapshot():
                    result = send_service_heartbeats({}, _DB(rows), now=now)
                self.assertEqual(vault.call_count, cycle + 1)
                self.assertTrue(all(item.delivered for item in result))
            self.assertEqual(transport.call_count, 4)
            self.assertEqual({call.args[0] for call in transport.call_args_list},
                             {url for provider in providers for url in provider['push'].values()})

    @mock.patch('fedora_system_monitor.capsules.service_health.configured_push_keys')
    @mock.patch('fedora_system_monitor.capsules.service_health.send_named_heartbeat')
    def test_retired_service_never_sends_from_historical_sample(self, sender, keys):
        identity = 'user:workflowy-roadmap-sync.service'
        keys.return_value = {service_monitor_key(identity)}
        result = send_service_heartbeats({'services': {'retired': [identity]}},
                                         _DB([{'device_id': identity}]))
        self.assertEqual([], result)
        sender.assert_not_called()

    @mock.patch('fedora_system_monitor.capsules.service_health.configured_push_keys')
    @mock.patch('fedora_system_monitor.capsules.service_health.send_named_heartbeat')
    def test_readable_report_never_masks_failure_or_staleness(self, sender, keys):
        import json
        identity = 'user:grindr-snapshot-health.service'
        keys.return_value = {service_monitor_key(identity)}
        now = datetime(2026, 10, 19, 1, 0, tzinfo=timezone.utc)
        config = {'services': {'health_reports': {identity: {'path': '/test/report', 'label': 'Snapshot Grindr'}}}}
        row = {'device_id': identity, 'timestamp_utc': now.isoformat(),
               'details_json': '{"active_state":"failed","sub_state":"failed","result":"exit-code"}'}
        report = {'observed_at': now.timestamp(), 'healthy': True, 'message': 'Chat complete: 78 su 84.'}
        with mock.patch('fedora_system_monitor.capsules.service_health.Path.read_text', return_value=json.dumps(report)):
            send_service_heartbeats(config, _DB([row]), now=now)
        self.assertFalse(sender.call_args.kwargs['healthy'])
        self.assertEqual(sender.call_args.kwargs['message'], report['message'])
        report['observed_at'] -= 181
        with mock.patch('fedora_system_monitor.capsules.service_health.Path.read_text', return_value=json.dumps(report)):
            send_service_heartbeats(config, _DB([row]), now=now)
        self.assertFalse(sender.call_args.kwargs['healthy'])
        self.assertIn('resoconto aggiornato', sender.call_args.kwargs['message'])

    @mock.patch('fedora_system_monitor.capsules.service_health.configured_push_keys')
    @mock.patch('fedora_system_monitor.capsules.service_health.send_named_heartbeat')
    def test_independent_services_send_concurrently(self, sender, keys):
        from threading import Barrier
        identities = ('alpha.service', 'beta.service')
        keys.return_value = {service_monitor_key(name) for name in identities}
        now = datetime(2026, 11, 6, tzinfo=timezone.utc)
        rows = [{'device_id': name, 'timestamp_utc': now.isoformat(),
                 'details_json': '{"active_state":"active","result":"success"}'}
                for name in identities]
        both_started = Barrier(2)

        def send(_config, endpoint, **kwargs):
            both_started.wait(timeout=3)
            return NotificationResult('uptime-kuma', endpoint, True, True, 'delivered')

        sender.side_effect = send
        result = send_service_heartbeats({}, _DB(rows), now=now)
        self.assertEqual([r.category for r in result],
                         [service_monitor_key(name) for name in identities])
        self.assertEqual(sender.call_count, 2)

    def test_readable_report_configuration_loads_from_toml(self):
        import tempfile
        from pathlib import Path
        from fedora_system_monitor.capsules.config import load_config
        with tempfile.TemporaryDirectory() as root:
            p = Path(root) / 'config.toml'
            p.write_text('[services.health_reports."user:grindr-snapshot-health.service"]\npath="/private/snapshot-alert.json"\nlabel="Snapshot Grindr"\n')
            config = load_config(p)
            self.assertIn('user:grindr-snapshot-health.service', config['services']['health_reports'])

    def test_monitor_key_is_stable_and_toml_safe(self):
        key = service_monitor_key("user:chrome-codex-switcher.service")
        self.assertEqual(key, service_monitor_key("user:chrome-codex-switcher.service"))
        self.assertRegex(key, r"^service_[a-z0-9_]+_[0-9a-f]{10}$")
        self.assertNotEqual(key, service_monitor_key("chrome-codex-switcher.service"))

    def test_monitor_spec_uses_independent_push_identity(self):
        spec = service_monitor_spec("example.service")
        self.assertEqual(spec.key, service_monitor_key("example.service"))
        self.assertIn("example.service", spec.name)

    @mock.patch(
        "fedora_system_monitor.capsules.service_health.send_named_heartbeat",
        return_value=NotificationResult("uptime-kuma", "service_x", True, True, "delivered"),
    )
    @mock.patch(
        "fedora_system_monitor.capsules.service_health.configured_push_keys",
    )
    def test_pushes_only_provisioned_service_and_accepts_successful_oneshot(self, keys, sender):
        identity = "example.service"
        keys.return_value = {service_monitor_key(identity)}
        now = datetime(2026, 9, 21, 20, 0, tzinfo=timezone.utc)
        rows = [
            {
                "device_id": identity,
                "value": 0,
                "timestamp_utc": now.isoformat(),
                "details_json": '{"active_state":"inactive","sub_state":"dead","result":"success","successful_inactive_oneshot":true}',
            },
            {
                "device_id": "unprovisioned.service",
                "value": 1,
                "timestamp_utc": now.isoformat(),
                "details_json": '{"active_state":"active","sub_state":"running","result":"success"}',
            },
        ]
        results = send_service_heartbeats({}, _DB(rows), now=now)

        self.assertEqual(len(results), 1)
        sender.assert_called_once()
        self.assertTrue(sender.call_args.kwargs["healthy"])
        self.assertEqual(sender.call_args.args[1], service_monitor_key(identity))

    @mock.patch(
        "fedora_system_monitor.capsules.service_health.send_named_heartbeat",
        return_value=NotificationResult("uptime-kuma", "service_x", True, True, "delivered"),
    )
    @mock.patch(
        "fedora_system_monitor.capsules.service_health.configured_push_keys",
    )
    def test_stale_scheduled_oneshot_is_down(self, keys, sender):
        identity = "user:workflowy-roadmap-sync.service"
        keys.return_value = {service_monitor_key(identity)}
        now = datetime(2026, 9, 24, 1, 0, tzinfo=timezone.utc)
        rows = [{
            "device_id": identity,
            "value": 0,
            "timestamp_utc": now.isoformat(),
            "details_json": '{"active_state":"inactive","sub_state":"dead","result":"success","successful_inactive_oneshot":true,"freshness_seconds":300,"last_success_age_seconds":901,"freshness_ok":false}',
        }]

        send_service_heartbeats({}, _DB(rows), now=now)

        self.assertFalse(sender.call_args.kwargs["healthy"])
        self.assertIn("freshness stale", sender.call_args.kwargs["message"])

    @mock.patch(
        "fedora_system_monitor.capsules.service_health.send_named_heartbeat",
        return_value=NotificationResult("uptime-kuma", "service_x", True, True, "delivered"),
    )
    @mock.patch(
        "fedora_system_monitor.capsules.service_health.configured_push_keys",
    )
    def test_fresh_scheduled_oneshot_is_up(self, keys, sender):
        identity = "user:workflowy-roadmap-sync.service"
        keys.return_value = {service_monitor_key(identity)}
        now = datetime(2026, 9, 24, 1, 0, tzinfo=timezone.utc)
        rows = [{
            "device_id": identity,
            "value": 0,
            "timestamp_utc": now.isoformat(),
            "details_json": '{"active_state":"inactive","sub_state":"dead","result":"success","successful_inactive_oneshot":true,"freshness_seconds":300,"last_success_age_seconds":75,"freshness_ok":true}',
        }]

        send_service_heartbeats({}, _DB(rows), now=now)

        self.assertTrue(sender.call_args.kwargs["healthy"])

    @mock.patch(
        "fedora_system_monitor.capsules.service_health.send_named_heartbeat",
        return_value=NotificationResult("uptime-kuma", "service_x", True, True, "delivered"),
    )
    @mock.patch("fedora_system_monitor.capsules.service_health.configured_push_keys")
    def test_running_scheduled_oneshot_requires_previous_fresh_success(self, keys, sender):
        identity = "user:github-autosync.service"
        keys.return_value = {service_monitor_key(identity)}
        now = datetime(2026, 9, 24, 1, 0, tzinfo=timezone.utc)
        row = {"device_id": identity, "value": 0, "timestamp_utc": now.isoformat(),
               "details_json": '{"active_state":"activating","sub_state":"start","result":"success","running_oneshot":true,"freshness_ok":true}'}
        send_service_heartbeats({}, _DB([row]), now=now)
        self.assertTrue(sender.call_args.kwargs["healthy"])
        row["details_json"] = row["details_json"].replace('"freshness_ok":true', '"freshness_ok":false')
        send_service_heartbeats({}, _DB([row]), now=now)
        self.assertFalse(sender.call_args.kwargs["healthy"])

    @mock.patch(
        "fedora_system_monitor.capsules.service_health.send_named_heartbeat",
        return_value=NotificationResult("uptime-kuma", "service_x", True, True, "delivered"),
    )
    @mock.patch(
        "fedora_system_monitor.capsules.service_health.configured_push_keys",
    )
    def test_inactive_long_running_service_is_down(self, keys, sender):
        identity = "example.service"
        keys.return_value = {service_monitor_key(identity)}
        now = datetime(2026, 9, 21, 20, 0, tzinfo=timezone.utc)
        rows = [{
            "device_id": identity,
            "value": 0,
            "timestamp_utc": now.isoformat(),
            "details_json": '{"active_state":"inactive","sub_state":"dead","result":"success","successful_inactive_oneshot":false}',
        }]

        send_service_heartbeats({}, _DB(rows), now=now)

        self.assertFalse(sender.call_args.kwargs["healthy"])


    def test_report_refresh_during_slow_sends_uses_current_clock(self):
        start = datetime(2026, 10, 19, 17, 0, tzinfo=timezone.utc)
        later = start + timedelta(seconds=90)
        identities = ['earlier.service', 'user:grindr-snapshot-health.service']
        details = json.dumps(dict(active_state='inactive', sub_state='dead',
                                  result='success', successful_inactive_oneshot=True))
        rows = [dict(device_id=identity, timestamp_utc=start.isoformat(),
                     details_json=details) for identity in identities]
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'report.json'
            report.write_text(json.dumps(dict(observed_at=later.timestamp(),
                                              healthy=True, message='Fresh report')))
            config = {'services': {'health_reports': {
                identities[1]: {'path': str(report), 'label': 'Snapshot Grindr'}}}}
            with mock.patch('fedora_system_monitor.capsules.service_health.configured_push_keys',
                            return_value={service_monitor_key(v) for v in identities}), \
                 mock.patch('fedora_system_monitor.capsules.service_health.send_named_heartbeat') as sender, \
                 mock.patch('fedora_system_monitor.capsules.service_health.datetime') as clock:
                clock.now.side_effect = [start, later]
                clock.fromisoformat.side_effect = datetime.fromisoformat
                send_service_heartbeats(config, _DB(rows))
            self.assertTrue(sender.call_args_list[1].kwargs['healthy'])
            self.assertEqual('Fresh report', sender.call_args_list[1].kwargs['message'])

    def test_custom_report_failures_remain_down(self):
        now = datetime(2026, 10, 19, 17, 0, tzinfo=timezone.utc)
        identity = 'user:grindr-snapshot-health.service'
        row = dict(device_id=identity, timestamp_utc=now.isoformat(),
                   details_json=json.dumps(dict(active_state='inactive', result='success',
                                                successful_inactive_oneshot=True)))
        cases = [
            ('fresh', dict(observed_at=now.timestamp(), healthy=True, message='Healthy'), True),
            ('stale', dict(observed_at=now.timestamp()-181, healthy=True, message='Old'), False),
            ('future', dict(observed_at=now.timestamp()+31, healthy=True, message='Future'), False),
            ('unhealthy', dict(observed_at=now.timestamp(), healthy=False, message='Not healthy'), False),
            ('invalid', dict(observed_at=now.timestamp(), healthy='true', message='Invalid'), False),
            ('missing', None, False),
        ]
        for label, body, expected in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                report = Path(temporary) / 'report.json'
                if body is not None:
                    report.write_text(json.dumps(body))
                config = {'services': {'health_reports': {
                    identity: {'path': str(report), 'label': 'Snapshot Grindr'}}}}
                with mock.patch('fedora_system_monitor.capsules.service_health.configured_push_keys',
                                return_value={service_monitor_key(identity)}), \
                     mock.patch('fedora_system_monitor.capsules.service_health.send_named_heartbeat') as sender:
                    send_service_heartbeats(config, _DB([row]), now=now)
                self.assertEqual(expected, sender.call_args.kwargs['healthy'])

    def test_standalone_running_job_uses_fresh_report_despite_missed_completions(self):
        now = datetime(2026, 11, 27, 2, 31, 21, tzinfo=timezone.utc)
        identity = 'user:archive-health.service'
        details = dict(active_state='activating', sub_state='start', result='success',
                       running_oneshot=True, successful_inactive_oneshot=False,
                       freshness_ok=False, last_success_age_seconds=180.55,
                       freshness_seconds=180, restart_loop=False)
        cases = [
            ('fresh standalone receipt', {}, {}, True, 0, True),
            ('ordinary job', {}, {}, False, 0, False),
            ('failed invocation', {'result': 'exit-code'}, {}, True, 0, False),
            ('restart loop', {'restart_loop': True}, {}, True, 0, False),
            ('inactive stale job', {'active_state': 'inactive', 'running_oneshot': False,
                                   'successful_inactive_oneshot': True}, {}, True, 0, False),
            ('stale receipt', {}, {'observed_at': now.timestamp()-181}, True, 0, False),
            ('unhealthy receipt', {}, {'healthy': False}, True, 0, False),
            ('stale service sample', {}, {}, True, 181, False),
        ]
        for label, changed, report_changed, standalone, sample_age, expected in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / 'report.json'
                report = dict(observed_at=now.timestamp(), healthy=True, message='Archive current')
                report.update(report_changed)
                path.write_text(json.dumps(report))
                config = {'services': {'health_reports': {identity: {
                    'path': str(path), 'standalone': standalone}}}}
                row = dict(device_id=identity,
                           timestamp_utc=(now-timedelta(seconds=sample_age)).isoformat(),
                           details_json=json.dumps(details | changed))
                with mock.patch('fedora_system_monitor.capsules.service_health.configured_push_keys',
                                return_value={service_monitor_key(identity)}), \
                     mock.patch('fedora_system_monitor.capsules.service_health.send_named_heartbeat') as sender:
                    send_service_heartbeats(config, _DB([row]), now=now)
                self.assertEqual(expected, sender.call_args.kwargs['healthy'])

    def test_service_sample_that_expires_during_sends_remains_down(self):
        start = datetime(2026, 10, 19, 17, 0, tzinfo=timezone.utc)
        identities = ['earlier.service', 'later.service']
        rows = [dict(device_id=identity, timestamp_utc=start.isoformat(),
                     details_json='{"active_state":"active","result":"success"}')
                for identity in identities]
        with mock.patch('fedora_system_monitor.capsules.service_health.configured_push_keys',
                        return_value={service_monitor_key(v) for v in identities}), \
             mock.patch('fedora_system_monitor.capsules.service_health.send_named_heartbeat') as sender, \
             mock.patch('fedora_system_monitor.capsules.service_health.datetime') as clock:
            clock.now.side_effect = [start, start + timedelta(seconds=181)]
            clock.fromisoformat.side_effect = datetime.fromisoformat
            send_service_heartbeats({}, _DB(rows))
        self.assertTrue(sender.call_args_list[0].kwargs['healthy'])
        self.assertFalse(sender.call_args_list[1].kwargs['healthy'])


if __name__ == "__main__":
    unittest.main()
