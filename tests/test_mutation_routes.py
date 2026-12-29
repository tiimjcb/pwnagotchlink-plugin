from contextlib import ExitStack
import json
from unittest.mock import patch
from io import BytesIO
from urllib.error import HTTPError

from configuration_support import ConfigurationTestCase, module


class MutationRoutesTests(ConfigurationTestCase):
    def test_reset_only_forgets_backend_token_and_keeps_local_pairing_in_local_mode(self):
        with patch.object(self.plugin, '_is_local_mode', return_value=True), \
                patch.object(self.plugin, '_write_backend_registration_state') as store, \
                patch.object(self.plugin, '_forget_live_activity_state') as forget, \
                patch.object(self.plugin, '_write_pairing_state') as pair, \
                patch.object(self.plugin, '_backend_post_json') as backend:
            response = self.signed('backend/forget-token', 'POST', b'{}', self.csrf_headers())
            self.assertEqual(response.status_code, 200, response.json)
            self.assertFalse(response.json['has_backend_token'])
            store.assert_called_once_with('')
            forget.assert_called_once()
            pair.assert_not_called()
            backend.assert_not_called()

    def test_live_activity_local_mode_rejected_even_when_a_session_is_already_active(self):
        self.plugin.live_activity_enabled = True
        self.plugin.live_activity_session_id = 'old-session'
        with patch.object(self.plugin, '_is_local_mode', return_value=True), \
                patch.object(self.plugin, '_backend_post_json') as backend:
            response = self.signed('live-activity/start', 'POST', b'{}', self.csrf_headers())
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.json['error'], 'local_mode_enabled')
            backend.assert_not_called()

    def test_actual_backend_http_rejection_preserves_status_and_exact_token_semantics(self):
        for status, code in ((401, 'invalid_token'), (503, 'internal_error')):
            rejection = HTTPError('https://fixture.invalid/hello', status, 'fixture', {},
                                  BytesIO(json.dumps({'error': code}).encode()))
            with patch.object(module, 'urlopen', side_effect=rejection), \
                    patch.object(self.plugin, '_get_backend_base_url', return_value='https://fixture.invalid'), \
                    patch.object(self.plugin, '_get_backend_auth_token', return_value='fixture-token'), \
                    patch.object(self.plugin, '_write_backend_registration_state') as store:
                _, error = self.plugin._backend_get_json('/hello', token='fixture-token')
                self.assertEqual(error['status'], status)
                if status == 401: store.assert_called_once_with('')
                else: store.assert_not_called()

    def test_every_mutation_rejects_get_and_missing_csrf_before_dispatch(self):
        handlers = ('_handle_pair', '_handle_register_temp_code', '_handle_clock_request',
                    '_handle_save_configuration', '_handle_toggle_plugin', '_handle_set_plugin_config',
                    '_handle_add_plugin_config', '_handle_delete_plugin_config', '_handle_delete_handshake',
                    '_handle_add_handshake_gps', '_handle_live_activity_start', '_handle_live_activity_stop',
                    '_handle_restart', '_handle_reboot', '_handle_shutdown', '_handle_reset_rpizero2_wifi',
                    '_handle_disable_pairing_mode')
        with ExitStack() as stack:
            mocks = [stack.enter_context(patch.object(self.plugin, name)) for name in handlers]
            headers = self.csrf_headers()
            for route in sorted(self.plugin.MUTATION_ROUTES):
                with self.subTest(route=route):
                    self.assertEqual(self.signed(route).status_code, 405)
                    self.assertEqual(self.signed(route, 'POST', b'{}', {'Content-Type': 'application/json'}).status_code, 400)
                    self.assertEqual(self.signed(route, 'POST', b'[]', headers).status_code, 400)
            for mock in mocks:
                mock.assert_not_called()

    def test_public_csrf_bootstrap_never_authorizes_a_protected_action(self):
        headers = self.csrf_headers()
        with patch.object(self.plugin, '_schedule_reboot') as reboot:
            response = self.client.post('/plugins/pwnagotchlink/reboot', data=b'{}', headers=headers)
            self.assertEqual(response.status_code, 401)
            reboot.assert_not_called()
        with patch.object(self.plugin, '_get_allow_pwnagotchlink_pairing', return_value=False), \
                patch.object(self.plugin, '_write_pairing_state') as pair:
            response = self.client.post('/plugins/pwnagotchlink/pair', data=b'{}', headers=headers)
            self.assertEqual(response.status_code, 403)
            pair.assert_not_called()

    def test_pair_uses_json_without_an_existing_token_or_clock_alignment(self):
        self.app.config['WTF_CSRF_CHECK_DEFAULT'] = True
        body = dict(app_version='1.0.0', client_id='fixture-client', client_name='Téléphone & test', timestamp=1794560000)
        with ExitStack() as stack:
            values = {'_get_allow_pwnagotchlink_pairing': True, '_has_registered_client': False,
                      '_get_or_create_device_id': 'fixture-device', '_get_name': 'Fixture',
                      '_get_pwnagotchi_version': 'fixture', '_has_backend_auth_token': False,
                      '_build_auth_metadata': {}, '_build_pairing_metadata': {},
                      '_sync_clock_from_phone': 'already_aligned'}
            for name, value in values.items():
                stack.enter_context(patch.object(self.plugin, name, return_value=value))
            store = stack.enter_context(patch.object(self.plugin, '_write_pairing_state'))
            response = self.client.post('/plugins/pwnagotchlink/pair', data=json.dumps(body), headers=self.csrf_headers())
            self.assertEqual(response.status_code, 200, response.json)
            self.assertEqual(store.call_args.kwargs['client_name'], body['client_name'])
            self.assertEqual(store.call_args.kwargs['client_id'], body['client_id'])
            self.assertFalse(response.json['replaced_existing_pairing'])

    def test_reboot_shutdown_and_pairing_disable_use_the_existing_actions(self):
        headers = self.csrf_headers()
        for route, callback in [('reboot', '_schedule_reboot'), ('shutdown', '_schedule_shutdown')]:
            with self.subTest(route=route), patch.object(self.plugin, callback) as action, \
                    patch.object(self.plugin, '_forget_live_activity_state'):
                response = self.signed(route, 'POST', b'{}', headers)
                self.assertEqual(response.status_code, 200, response.json)
                action.assert_called_once_with()
        with patch.object(self.plugin, '_get_mode', return_value='AUTO'), \
                patch.object(self.plugin, '_disable_pairing_mode_in_config', return_value=(True, 'fixture', None)), \
                patch.object(self.plugin, '_schedule_restart_in_mode') as restart, \
                patch.object(self.plugin, '_forget_live_activity_state'):
            response = self.signed('disable-pairing-mode', 'POST', b'{}', headers)
            self.assertEqual(response.status_code, 200, response.json)
            restart.assert_called_once_with('AUTO')

    def test_backend_enrollment_takes_its_code_from_json(self):
        self.plugin._write_pairing_state('fixture-paired-token', 'fixture-client', 'Fixture', '1')
        with patch.object(self.plugin, '_get_or_create_device_id', return_value='fixture-device'), \
                patch.object(self.plugin, '_get_backend_base_url', return_value='https://fixture.invalid'), \
                patch.object(self.plugin, '_backend_post_json', return_value=({'token': 'fixture-backend'}, None)) as post, \
                patch.object(self.plugin, '_write_backend_registration_state', return_value=True), \
                patch.object(self.plugin, '_backend_get_json', return_value=({'ok': True}, None)):
            response = self.signed('register', 'POST', json.dumps({'code': 'fixture-code'}), self.csrf_headers())
            self.assertEqual(response.status_code, 200, response.json)
            self.assertEqual(post.call_args.args[1]['code'], 'fixture-code')

    def test_whitelist_has_no_dedicated_routes(self):
        for route in ('whitelist', 'whitelist/add', 'whitelist/remove', 'whitelist-add', 'whitelist-remove'):
            with self.subTest(route=route):
                self.assertEqual(self.signed(route).status_code, 404)
                self.assertEqual(self.signed(route, 'POST', b'{}', self.csrf_headers()).status_code, 404)

    def test_gps_post_preserves_its_nested_json_payload(self):
        capture = self.path.parent / 'fixture.pcap'
        capture.write_bytes(b'fixture')
        gps = dict(latitude=48.0, longitude=2.0, accuracy=5.0, timestamp=self.plugin._now_ts())
        with patch.object(self.plugin, '_get_handshakes_dir', return_value=str(self.path.parent)), \
                patch.object(self.plugin, '_get_handshake_by_filename', return_value=({'filename': capture.name}, None)), \
                patch.object(self.plugin, '_record_handshake_upsert'), patch.object(self.plugin, '_broadcast_event'):
            response = self.signed('handshake/add-gps', 'POST', json.dumps(dict(filename=capture.name, gps=gps)), self.csrf_headers())
            self.assertEqual(response.status_code, 200, response.json)
            self.assertEqual(response.json['gps']['latitude'], gps['latitude'])
            self.assertEqual(response.json['gps']['longitude'], gps['longitude'])
            missing = self.signed('handshake/add-gps', 'POST', json.dumps(dict(filename=capture.name)), self.csrf_headers())
            self.assertEqual(missing.status_code, 400)
            self.assertEqual(missing.json['error'], 'invalid_gps')

    def test_live_activity_posts_keep_the_existing_backend_flow(self):
        with patch.object(self.plugin, '_get_backend_auth_token', return_value='fixture-backend'), \
                patch.object(self.plugin, '_build_live_activity_payload', return_value={'session_count': 0}), \
                patch.object(self.plugin, '_backend_post_json', return_value=({'ok': True}, None)), \
                patch.object(self.plugin, '_start_live_activity_heartbeats'), \
                patch.object(self.plugin, '_end_live_activity', return_value=({'ok': True}, None)) as stop:
            response = self.signed('live-activity/start', 'POST', b'{}', self.csrf_headers())
            self.assertEqual(response.status_code, 200, response.json)
            response = self.signed('live-activity/stop', 'POST', b'{}', self.csrf_headers())
            self.assertEqual(response.status_code, 200, response.json)
            stop.assert_called_once()

    def test_csrf_bootstrap_does_not_require_the_optional_config_cipher(self):
        with patch.object(self.plugin, '_configuration_sealing_available', return_value=False):
            response = self.client.get('/plugins/pwnagotchlink/csrf-token')
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.json['csrf_token'])
            self.assertEqual(response.json['transport'], '')

    def test_backend_checks_are_signed_and_local_mode_never_calls_outbound(self):
        for path in ('backend/check', 'backend/test'):
            self.assertEqual(self.client.get('/plugins/pwnagotchlink/'+path).status_code, 401)
            with patch.object(self.plugin, '_is_local_mode', return_value=True), \
                    patch.object(self.plugin, '_backend_get_json') as backend:
                response = self.signed(path)
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.json['error'], 'local_mode_enabled')
                backend.assert_not_called()

    def test_backend_reachability_is_a_real_health_request_without_token(self):
        with patch.object(self.plugin, '_backend_get_json', return_value=({'ok': True}, None)) as backend:
            response = self.signed('backend/check')
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.json['ok'])
            backend.assert_called_once_with('/healthz', token=None)

    def test_backend_test_keeps_token_on_server_failure_but_clears_explicit_invalid_token(self):
        with patch.object(self.plugin, '_get_backend_auth_token', return_value='fixture-token'), \
                patch.object(self.plugin, '_write_backend_registration_state') as store:
            with patch.object(self.plugin, '_backend_get_json', return_value=(None, {'ok': False, 'status': 503, 'error': 'internal_error'})):
                self.assertEqual(self.signed('backend/test').status_code, 503)
                store.assert_not_called()
            with patch.object(self.plugin, '_backend_get_json', return_value=(None, {'ok': False, 'status': 401, 'error': 'invalid_token'})):
                self.assertEqual(self.signed('backend/test').status_code, 401)
                store.assert_called_once_with('')
