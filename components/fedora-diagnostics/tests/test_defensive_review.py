from hashlib import sha256
import unittest

from fedora_diagnostics.boot_evidence import BOOT_CHECKS, review_boot_observations, uki_section_mismatches
from fedora_diagnostics.intrusion_policy import Policy


class BootEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            '.linux': b'kernel bytes', '.initrd': b'initrd bytes',
            '.cmdline': b'fixture-boot\0', '.uname': b'fixture-kernel\0',
            '.osrel': b'NAME=Fixture\n\0',
        }
        self.expectations = {
            'kernel_sha256': sha256(b'kernel bytes').hexdigest(),
            'initrd_sha256': sha256(b'initrd bytes').hexdigest(),
            'cmdline': b'fixture-boot', 'version': 'fixture-kernel',
            'os_release': b'NAME=Fixture\n',
        }

    def test_equal_sections(self):
        self.assertEqual(uki_section_mismatches(self.payload, **self.expectations), ())

    def test_missing_and_changed_sections(self):
        payload = dict(self.payload, **{'.initrd': b'changed', '.uname': b'other'})
        del payload['.linux']
        self.assertEqual(uki_section_mismatches(payload, **self.expectations),
                         ('.linux', '.initrd', '.uname'))

    def test_missing_evidence_and_failed_evidence_stay_distinct(self):
        result = review_boot_observations({
            'secure_boot_enabled': True, 'tpm_setup_ok': 'true', 'tpm_audit_clear': False})
        self.assertEqual(result['failed'], ('tpm_audit_clear',))
        self.assertIn('tpm_setup_ok', result['unknown'])
        self.assertIn('measured_uki', result['unknown'])
        self.assertNotIn('secure_boot_enabled', result['unknown'])
        self.assertEqual(review_boot_observations(dict.fromkeys(BOOT_CHECKS, True)),
                         {'failed': (), 'unknown': ()})


class IntrusionPolicyTests(unittest.TestCase):
    event = {'MESSAGE': 'pam_unix(gdm-password:auth): authentication failure',
             '_EXE': '/usr/libexec/gdm-session-worker', '_SYSTEMD_UNIT': 'gdm.service',
             '_UID': '0', 'SYSLOG_IDENTIFIER': 'gdm-password]'}

    def test_groups_only_trusted_fixture_events(self):
        policy = Policy()
        self.assertEqual(policy.evaluate(dict(self.event, _UID='1000'), 0, True), 'ignored')
        self.assertEqual([policy.evaluate(self.event, t, True) for t in (1, 2, 3, 4)],
                         ['counted', 'counted', 'trigger', 'counted'])

    def test_resets_when_unlocked_or_after_success(self):
        policy = Policy()
        self.assertEqual(policy.evaluate(self.event, 1, True), 'counted')
        self.assertEqual(policy.evaluate(self.event, 2, False), 'ignored')
        self.assertEqual(policy.evaluate(self.event, 3, True), 'counted')
        self.assertEqual(policy.evaluate(dict(self.event, MESSAGE='PAM res=success'), 4, True),
                         'ignored')
        self.assertEqual(policy.evaluate(self.event, 5, True), 'counted')

    def test_retains_original_rolling_window(self):
        policy = Policy()
        self.assertEqual([policy.evaluate(self.event, t, True) for t in (1, 130, 131, 132)],
                         ['counted', 'counted', 'counted', 'trigger'])
