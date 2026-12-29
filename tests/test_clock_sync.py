import time
import unittest
from unittest.mock import Mock, patch
from flask import request
from test_capture_metadata import module
from configuration_support import ConfigurationTestCase


class ClockSyncTests(ConfigurationTestCase):
    def challenge(self):
        with self.app.test_request_context('/plugins/pwnagotchlink/clock/challenge'):
            response, status = self.plugin._handle_clock_request('clock/challenge', request)
        self.assertEqual(status, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        return response.get_json()['challenge']

    def sync(self, nonce, timestamp=1794560000, signature=None):
        headers = self.csrf_headers()
        headers.update({'X-PwnagotchLink-Timestamp': str(timestamp), 'X-PwnagotchLink-Nonce': nonce})
        with self.app.test_request_context('/plugins/pwnagotchlink/clock/sync', method='POST', data=b'{}', headers=headers):
            headers['X-PwnagotchLink-Signature'] = signature or self.plugin._compute_expected_signature(
                'clock/sync', request, timestamp, nonce)
        response = self.client.post('/plugins/pwnagotchlink/clock/sync', data=b'{}', headers=headers)
        return response.get_json(), response.status_code

    def test_signed_challenge_works_with_wrong_clock_and_replay_fails(self):
        nonce = self.challenge()
        with patch.object(self.plugin, '_sync_clock_from_phone', return_value='phone_synchronized') as setter:
            data, status = self.sync(nonce)
            self.assertEqual(status, 200)
            self.assertTrue(data['ok'])
            setter.assert_called_once_with(1794560000)
            self.assertEqual(self.sync(nonce)[1], 401)

    def test_bad_signature_does_not_set_clock_and_consumes_challenge(self):
        nonce = self.challenge()
        with patch.object(self.plugin, '_sync_clock_from_phone') as setter:
            self.assertEqual(self.sync(nonce, signature='bad')[1], 401)
            self.assertEqual(self.sync(nonce)[1], 401)
            setter.assert_not_called()

    def test_expired_challenge_and_arbitrary_nonce_rejected(self):
        nonce = self.challenge()
        self.plugin._clock_challenges[nonce] = time.monotonic() - 1
        self.assertEqual(self.sync(nonce)[1], 401)
        self.assertEqual(self.sync('unknown-nonce')[1], 401)

    def test_timestamp_is_covered_by_signature(self):
        nonce = self.challenge()
        with self.app.test_request_context('/plugins/pwnagotchlink/clock/sync', method='POST', data=b'{}'):
            signature = self.plugin._compute_expected_signature('clock/sync', request, 1794560000, nonce)
        self.assertEqual(self.sync(nonce, timestamp=1794560001, signature=signature)[1], 401)

    def test_ntp_synchronized_never_changes_clock(self):
        with patch.object(module.subprocess, 'run', return_value=Mock(stdout='yes\n')), \
                patch.object(module.time, 'clock_settime') as setter:
            self.assertEqual(self.plugin._sync_clock_from_phone(1794560000), 'ntp_synchronized')
            setter.assert_not_called()

    def test_unsynchronized_sets_clock(self):
        with patch.object(module.subprocess, 'run', return_value=Mock(stdout='no\n')), \
                patch.object(module.time, 'time', return_value=1700000000), \
                patch.object(module.time, 'clock_settime') as setter:
            self.assertEqual(self.plugin._sync_clock_from_phone(1794560000), 'phone_synchronized')
            setter.assert_called_once_with(module.time.CLOCK_REALTIME, 1794560000)

    def test_unknown_ntp_state_and_invalid_timestamp_do_not_change_clock(self):
        with patch.object(module.subprocess, 'run', return_value=Mock(stdout='unknown')), \
                patch.object(module.time, 'clock_settime') as setter:
            self.assertEqual(self.plugin._sync_clock_from_phone(1794560000), 'unavailable')
            self.assertEqual(self.plugin._sync_clock_from_phone(1), 'invalid_timestamp')
            setter.assert_not_called()

    def test_challenges_bounded_and_wrong_method_rejected(self):
        for _ in range(64):
            self.challenge()
        with self.app.test_request_context(method='GET'):
            self.assertEqual(self.plugin._handle_clock_request('clock/challenge', request)[1], 429)
        with self.app.test_request_context(method='GET'):
            self.assertEqual(self.plugin._handle_clock_request('clock/sync', request)[1], 405)
