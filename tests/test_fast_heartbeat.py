"""A held maintenance lock must not hide current minute health."""
from argparse import Namespace
from contextlib import ExitStack
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from fedora_system_monitor.capsules.command import exclusive_lock
from fedora_system_monitor.capsules.notifications import NotificationResult
from fedora_system_monitor.capsules.runtime import coordinator


class FastHeartbeatTests(unittest.TestCase):
    def test_standalone_report_is_excluded_from_category_notifications(self):
        identity = 'user:grindr-snapshot-health.service'
        config = {'services': {'health_reports': {identity: {'standalone': True}}}}
        db = Mock()
        db.active_alerts.return_value = [
            {'category': 'service', 'name': 'service.active', 'device_id': identity, 'alert_key': 'snapshot',
             'severity': 'warning'},
            {'category': 'service', 'name': 'service.active', 'device_id': 'other.service', 'alert_key': 'other',
             'severity': 'critical', 'message': 'Other service failed'},
        ]
        signature, _ = coordinator._endpoint_alert_snapshot(db, 'services', config)
        self.assertEqual(signature['alerts'], [('other', 'critical')])
        transition = Mock(category='service', device_id='systemd-unit:' + identity)
        transition.name = 'service.active'
        with patch.object(coordinator, 'send_category_heartbeat') as send:
            coordinator._flush_transition_notifications(db, [transition], config)
            send.assert_not_called()

    def test_resource_failures_keep_manager_boundaries_for_standalone_reports(self):
        reports = {'user:worker:daily.service': {'standalone': True},
                   'batch.service': {'standalone': True},
                   'user:other.service': {'standalone': False}}
        config = {'services': {'health_reports': reports}}
        name = 'service.resource.failed_runs'
        db = Mock()
        with patch.object(coordinator, 'operator_identity', return_value=('operator', Path('/home/operator'), 1000)):
            for unit in ('user:1000:worker:daily.service', 'system:batch.service'):
                failure = {'category': 'service', 'name': name, 'device_id': unit,
                           'alert_key': unit, 'severity': 'warning'}
                db.active_alerts.return_value = [failure]
                self.assertEqual(coordinator._endpoint_alert_snapshot(db, 'services', config)[0],
                                 {'healthy': True, 'alerts': []})
                transition = Mock(category='service', device_id='systemd-unit:' + unit)
                transition.name = name
                with patch.object(coordinator, 'send_category_heartbeat') as send:
                    coordinator._flush_transition_notifications(db, [transition], config)
                    send.assert_not_called()
            for unit in ('user:1001:worker:daily.service', 'user:1000:other.service', 'user:1000:batch.service',
                         'system:worker:daily.service', 'system:user:worker:daily.service', 'user:x:batch.service',
                         'system:other.service'):
                with self.subTest(unit=unit):
                    self.assertEqual(coordinator._category_alert_endpoint('service', name, unit, config), 'services')
        with patch.object(coordinator, 'operator_identity', return_value=('missing', Path('/tmp'), -1)):
            self.assertEqual(coordinator._category_alert_endpoint('service', name, 'user:1000:worker:daily.service',
                                                                 config), 'services')

    def test_resource_advisories_do_not_change_service_availability(self):
        advisory = {'category': 'service', 'name': 'service.resource.completed_cpu_seconds',
                    'device_id': 'system:example.service', 'alert_key': 'cpu',
                    'severity': 'warning'}
        db = Mock()
        db.active_alerts.return_value = [advisory]
        signature, _ = coordinator._endpoint_alert_snapshot(db, 'services', {})
        self.assertEqual(signature, {'healthy': True, 'alerts': []})

        transition = Mock(category='service', device_id=advisory['device_id'])
        transition.name = advisory['name']
        with patch.object(coordinator, 'send_category_heartbeat') as send:
            coordinator._flush_transition_notifications(db, [transition], {})
            send.assert_not_called()

        failure = {**advisory, 'name': 'service.resource.failed_runs', 'alert_key': 'job'}
        db.active_alerts.return_value.append(failure)
        signature, _ = coordinator._endpoint_alert_snapshot(db, 'services', {})
        self.assertEqual(signature, {'healthy': False, 'alerts': [('job', 'warning')]})

    def test_busy_slow_collection_defers_without_losing_heartbeat_or_clearing_alerts(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            db = Mock(path=root / 'db.sqlite')
            db.get_state.return_value = 0
            db.active_alerts.return_value = [
                {'category': 'storage', 'name': 'filesystem_read_only'},
                {'category': 'service', 'name': 'service.resource.memory_mib'},
                {'category': 'service', 'name': 'service.resource.failed_runs', 'device_id': 'system:batch.service'},
            ]
            config = {'monitor': {'lock_path': str(root / 'collector.lock')},
                      'services': {'health_reports': {'batch.service': {'standalone': True}}}}
            run = stack.enter_context(patch.object(coordinator, '_run_isolated_scope',
                side_effect=lambda args, scope, config, db:
                    {'scope': scope, 'outcome': 'ok', 'duration_ms': 1}))
            sent = NotificationResult('uptime-kuma', 'fixture', True, True, 'delivered')
            heartbeat = stack.enter_context(patch.object(coordinator, 'send_category_heartbeat', return_value=sent))
            stack.enter_context(patch.object(coordinator, '_endpoint_alert_snapshot', return_value=({}, [])))
            stack.enter_context(patch.object(coordinator, '_discord_exporter_service_health', return_value=(True, 'fixture')))
            stack.enter_context(patch.object(coordinator, 'prompt_history_freshness', return_value=(True, 'fixture')))
            stack.enter_context(patch.object(coordinator, 'send_named_heartbeat', return_value=sent))
            services = stack.enter_context(patch.object(coordinator, 'send_service_heartbeats', return_value=[]))
            stack.enter_context(patch.object(coordinator, 'send_event_job_heartbeats', return_value=[]))
            with exclusive_lock(root / 'collector.lock.slow', timeout=0):
                report = coordinator._collect_command_with_kuma_snapshot(Namespace(scope='fast'), config, db)
            self.assertEqual([(r['scope'], r['outcome']) for r in report['results']],
                             [('minute', 'ok'), ('five_minute', 'deferred'), ('fifteen_minute', 'deferred')])
            self.assertEqual([call.args[1] for call in run.call_args_list], ['minute'])
            successes = [call.args[0] for call in db.set_state.call_args_list if call.args[0].startswith('last-success:')]
            self.assertEqual(successes, ['last-success:minute'])
            storage = next(call for call in heartbeat.call_args_list if call.args[1] == 'storage')
            self.assertFalse(storage.kwargs['healthy'])
            service_status = next(call for call in heartbeat.call_args_list if call.args[1] == 'services')
            self.assertTrue(service_status.kwargs['healthy'])
            services.assert_called_once()
            self.assertFalse(services.call_args.kwargs['collector_failed'])
            # The unchanged due timestamps allow the next ordinary tick to retry.
            run.reset_mock()
            heartbeat.reset_mock()
            db.active_alerts.return_value.append({'category': 'service', 'name': 'service.active'})
            report = coordinator._collect_command_with_kuma_snapshot(Namespace(scope='fast'), config, db)
            self.assertEqual([call.args[1] for call in run.call_args_list], ['minute', 'five_minute', 'fifteen_minute'])
            self.assertTrue(all(r['outcome'] == 'ok' for r in report['results']))
            service_status = next(call for call in heartbeat.call_args_list if call.args[1] == 'services')
            self.assertFalse(service_status.kwargs['healthy'])
