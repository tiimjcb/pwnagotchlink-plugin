import base64
import json
import threading
from io import BytesIO
from urllib.error import HTTPError, URLError
from unittest.mock import patch
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from configuration_support import ConfigurationTestCase, module


class PremiumEnrollmentTests(ConfigurationTestCase):
    def test_terminal_backend_rejections_remove_only_backend_access_and_stop_future_pushes(self):
        self.plugin._write_pairing_state('local-secret', 'phone-a', 'Phone', '1')
        proof = self.plugin._backend_enrollment_proof('code-a')
        identity = self.plugin._read_identity_file()
        for method in ('GET', 'POST'):
            for status, code in ((401, 'invalid_token'), (403, 'subscription_required')):
                with self.subTest(method=method, status=status):
                    self.plugin._write_backend_registration_state('backend-token')
                    stop = threading.Event()
                    self.plugin._live_activity_stop_event = stop
                    self.plugin.live_activity_enabled = True
                    self.plugin.live_activity_session_id = 'active-session'
                    rejection = HTTPError('https://fixture.invalid', status, 'fixture', {},
                                          BytesIO(json.dumps({'error': code}).encode()))
                    with patch.object(module, 'urlopen', side_effect=rejection), \
                            patch.object(self.plugin, '_get_backend_base_url', return_value='https://fixture.invalid'):
                        if method == 'GET':
                            _, error = self.plugin._backend_get_json('/hello', token='backend-token')
                        else:
                            _, error = self.plugin._backend_post_json('/handshake', {}, token='backend-token')
                    self.assertEqual(error['status'], status)
                    self.assertFalse(self.plugin._has_backend_auth_token())
                    self.assertTrue(stop.is_set())
                    self.assertFalse(self.plugin.live_activity_enabled)
                    self.assertIsNone(self.plugin.live_activity_session_id)
                    saved = self.plugin._read_identity_file()
                    self.assertEqual(saved['paired_client_id'], 'phone-a')
                    self.assertEqual(saved['backend_enrollment_private_key'], identity['backend_enrollment_private_key'])
                    self.assertEqual(self.plugin._get_registered_auth_token(), 'local-secret')
                    with patch.object(module, 'urlopen') as network:
                        self.assertFalse(self.plugin._notify_backend_handshake({'filename': 'fixture.pcap'}))
                        self.plugin._resume_live_activity_after_boot('test')
                        network.assert_not_called()
                    replacement = self.plugin._backend_enrollment_proof('code-b')
                    self.assertEqual(replacement['device_public_key'], proof['device_public_key'])

    def test_temporary_failures_and_other_forbidden_errors_preserve_backend_access(self):
        self.plugin._write_backend_registration_state('backend-token')
        self.plugin.live_activity_enabled = True
        for status, code in ((403, 'client_mismatch'), (403, 'local_mode_enabled'), (401, 'auth_required'),
                             (500, 'subscription_required'), (503, 'subscription_verification_unavailable'),
                             (429, 'rate_limited')):
            for method in ('GET', 'POST'):
                with self.subTest(method=method, status=status, code=code):
                    rejection = HTTPError('https://fixture.invalid', status, 'fixture', {},
                                          BytesIO(json.dumps({'error': code}).encode()))
                    with patch.object(module, 'urlopen', side_effect=rejection):
                        if method == 'GET':
                            self.plugin._backend_get_json('/hello', token='backend-token')
                        else:
                            self.plugin._backend_post_json('/handshake', {}, token='backend-token')
                    self.assertEqual(self.plugin._get_backend_auth_token(), 'backend-token')
                    self.assertTrue(self.plugin.live_activity_enabled)
        with patch.object(module, 'urlopen', side_effect=URLError('offline')):
            self.plugin._backend_post_json('/handshake', {}, token='backend-token')
        self.assertEqual(self.plugin._get_backend_auth_token(), 'backend-token')

    def test_late_subscription_rejection_cannot_erase_a_reenrolled_token_or_stop_its_activity(self):
        self.plugin._write_backend_registration_state('replacement-token')
        self.plugin.live_activity_enabled = True
        stop = threading.Event()
        self.plugin._live_activity_stop_event = stop
        self.plugin._clear_rejected_backend_token('old-token', 403, {'error': 'subscription_required'})
        self.assertEqual(self.plugin._get_backend_auth_token(), 'replacement-token')
        self.assertTrue(self.plugin.live_activity_enabled)
        self.assertFalse(stop.is_set())

    def test_failed_stop_does_not_restart_heartbeats_after_backend_token_rejection(self):
        self.plugin._write_backend_registration_state('backend-token')
        self.plugin.live_activity_enabled = True
        self.plugin.live_activity_session_id = 'active-session'
        rejection = HTTPError('https://fixture.invalid', 403, 'fixture', {},
                              BytesIO(json.dumps({'error': 'subscription_required'}).encode()))
        with patch.object(module, 'urlopen', side_effect=rejection), \
                patch.object(self.plugin, '_start_live_activity_heartbeats') as start:
            _, error = self.plugin._end_live_activity('test', restart_on_failure=True)
        self.assertEqual(error['status'], 403)
        self.assertFalse(self.plugin._has_backend_auth_token())
        self.assertFalse(self.plugin.live_activity_enabled)
        start.assert_not_called()

    def test_failed_stop_on_temporary_outage_keeps_its_token_and_restarts_heartbeats(self):
        self.plugin._write_backend_registration_state('backend-token')
        self.plugin.live_activity_enabled = True
        self.plugin.live_activity_session_id = 'active-session'
        rejection = HTTPError('https://fixture.invalid', 503, 'fixture', {},
                              BytesIO(json.dumps({'error': 'subscription_verification_unavailable'}).encode()))
        with patch.object(module, 'urlopen', side_effect=rejection), \
                patch.object(self.plugin, '_start_live_activity_heartbeats') as start:
            _, error = self.plugin._end_live_activity('test', restart_on_failure=True)
        self.assertEqual(error['status'], 503)
        self.assertEqual(self.plugin._get_backend_auth_token(), 'backend-token')
        self.assertTrue(self.plugin.live_activity_enabled)
        start.assert_called_once()

    def test_pending_boot_and_handshake_retries_stop_after_another_request_rejects_the_token(self):
        def reject_during_wait(_):
            self.plugin._clear_rejected_backend_token('backend-token', 403, {'error': 'subscription_required'})
            return False

        self.plugin._write_backend_registration_state('backend-token')
        with patch.object(self.plugin, '_backend_post_json', return_value=(None, {'status': 503})) as request, \
                patch.object(self.plugin._live_activity_boot_resume_stop_event, 'wait', side_effect=reject_during_wait):
            self.plugin._resume_live_activity_after_boot('test')
        request.assert_called_once()

        self.plugin._write_backend_registration_state('backend-token')
        with patch.object(self.plugin, '_backend_post_json', return_value=(None, {'error': 'backend_unreachable'})) as request, \
                patch.object(self.plugin._handshake_shutdown, 'wait', side_effect=reject_during_wait):
            self.assertFalse(self.plugin._notify_backend_handshake({'filename': 'fixture.pcap'}))
        request.assert_called_once()

    def test_proof_survives_backend_token_loss_and_follows_current_pairing(self):
        self.plugin._write_pairing_state('fixture-paired-token', 'phone-a', 'Phone', '1')
        first = self.plugin._backend_enrollment_proof('code-a')
        self.plugin._write_backend_registration_state('temporary-backend-token')
        self.plugin._write_backend_registration_state('')
        self.plugin._write_pairing_state('another-local-token', 'phone-b', 'Phone', '1')
        second = self.plugin._backend_enrollment_proof('code-b')
        self.assertEqual(first['device_public_key'], second['device_public_key'])
        public_key = serialization.load_pem_public_key(second['device_public_key'].encode())
        message = '\n'.join(('pwnagotchlink-enrollment-v1', second['device_id'], 'phone-b', 'code-b'))
        public_key.verify(base64.b64decode(second['pairing_proof']), message.encode(), ec.ECDSA(hashes.SHA256()))
        self.assertNotIn('PRIVATE KEY', json.dumps(second))

    def test_missing_pairing_never_generates_a_usable_enrollment_proof(self):
        with self.assertRaises(ValueError):
            self.plugin._backend_enrollment_proof('code')

    def test_boot_resumes_server_session_and_sends_real_state_for_auto_start(self):
        self.plugin._write_backend_registration_state('backend-token')
        self.plugin._session_handshakes = 4
        with patch.object(self.plugin, '_backend_post_json', return_value=({'ok': True, 'live_activity': True,
                  'live_activity_session_id': 'original-ios-session'}, None)) as request, \
                patch.object(self.plugin, '_send_live_activity_heartbeat', return_value=True) as heartbeat, \
                patch.object(self.plugin, '_start_live_activity_heartbeats') as start:
            self.plugin._resume_live_activity_after_boot('test')
            self.assertEqual(request.call_args.args[0], '/live-activity/resume')
            self.assertEqual(request.call_args.args[1]['session_count'], 4)
            self.assertIn('started_at', request.call_args.args[1])
            heartbeat.assert_called_once_with('original-ios-session', 'backend-token')
            start.assert_called_once()

    def test_local_mode_never_calls_auto_start_endpoint(self):
        self.plugin._write_backend_registration_state('backend-token')
        with patch.object(self.plugin, '_is_local_mode', return_value=True), \
                patch.object(self.plugin, '_backend_post_json') as request:
            self.plugin._resume_live_activity_after_boot('test')
            request.assert_not_called()
