from unittest.mock import patch
from urllib.error import URLError

from configuration_support import ConfigurationTestCase, module


class LocalModeTests(ConfigurationTestCase):
    def test_all_backend_endpoints_block_before_network_or_url_resolution(self):
        self.plugin.options = {'local_mode': True}
        self.plugin._write_backend_registration_state('fixture-backend')
        with patch.object(module, 'urlopen') as network, \
                patch.object(self.plugin, '_get_backend_base_url') as base_url:
            for path in ('/healthz', '/hello', '/hello?session_id=test'):
                with self.subTest(path=path):
                    data, error = self.plugin._backend_get_json(path, token='fixture-backend')
                    self.assertIsNone(data)
                    self.assertEqual(error['error'], 'local_mode_enabled')
            for path in ('/register-get-token', '/handshake', '/battery',
                         '/live-activity/start', '/live-activity/resume',
                         '/live-activity/heartbeat', '/live-activity/end'):
                with self.subTest(path=path):
                    data, error = self.plugin._backend_post_json(path, {}, token='fixture-backend')
                    self.assertIsNone(data)
                    self.assertEqual(error['error'], 'local_mode_enabled')
            network.assert_not_called()
            base_url.assert_not_called()
        self.assertEqual(self.plugin._get_backend_auth_token(), 'fixture-backend')

    def test_enabling_local_mode_blocks_pending_retries(self):
        for worker in ('handshake', 'boot'):
            with self.subTest(worker=worker):
                self.plugin.options = {'local_mode': False}
                self.plugin._write_backend_registration_state('fixture-backend')

                def enable_local_mode(timeout):
                    self.plugin.options['local_mode'] = True
                    return False

                stop = (self.plugin._handshake_shutdown if worker == 'handshake'
                        else self.plugin._live_activity_boot_resume_stop_event)
                with patch.object(module, 'urlopen', side_effect=URLError('offline')) as network, \
                        patch.object(stop, 'wait', side_effect=enable_local_mode), \
                        patch.object(self.plugin, '_build_live_activity_payload', return_value={}):
                    if worker == 'handshake':
                        self.assertFalse(self.plugin._notify_backend_handshake({'filename': 'fixture.pcap'}))
                    else:
                        self.plugin._resume_live_activity_after_boot('test')
                    self.assertEqual(network.call_count, 1)
