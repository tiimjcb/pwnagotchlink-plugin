"""Frozen compatibility expectations; additions are allowed, removals/type changes fail.

These expectations are independent of runtime schemas. Review intentional contract
changes with the iOS maintainer rather than regenerating them from plugin output.
"""
from contextlib import ExitStack
import json
from unittest.mock import patch

from configuration_support import ConfigurationTestCase
from test_capture_metadata import capture

NUMBER = (int, float)
NULL = type(None)
GPS = {'detected': (bool, NULL), 'fix_quality': (str, NULL), 'source': str,
       'state': str, 'updated_at': (int, float, NULL)}
HANDSHAKE = {
    'id': str, 'filename': str, 'ssid': str, 'bssid': str, 'remote_slug': str,
    'captured_at': NUMBER, 'file_size': int, 'key_known': bool,
    'channel': (int, NULL), 'client_mac': (str, NULL), 'session': (int, NULL),
    'gps': NULL,
    'capture': {'format': str, 'packet_count': int, 'analysis_truncated': bool,
                'first_packet_at': NUMBER, 'last_packet_at': NUMBER,
                'duration_seconds': NUMBER, 'interface_names': [str], 'link_types': [int]},
}


class APIContractTests(ConfigurationTestCase):
    def setUp(self):
        super().setUp()
        self.plugin._get_handshakes_dir = lambda: str(self.path.parent)
        self.plugin._get_potfile_path = lambda: str(self.path.parent / 'missing.potfile')
        self.filename = 'Fixture_aabbccddeeff.pcapng'
        (self.path.parent / self.filename).write_bytes(capture())

    def assert_contract(self, value, schema, path='$'):
        if isinstance(schema, dict):
            self.assertIs(type(value), dict, path)
            for key, child in schema.items():
                self.assertIn(key, value, f'{path}.{key} was removed')
                self.assert_contract(value[key], child, f'{path}.{key}')
        elif isinstance(schema, list):
            self.assertIs(type(value), list, path)
            for index, item in enumerate(value):
                self.assert_contract(item, schema[0], f'{path}[{index}]')
        else:
            types = schema if isinstance(schema, tuple) else (schema,)
            # bool is an int subclass, but changing a number to bool breaks decoders.
            self.assertIn(type(value), types, path)

    def response(self, route, schema, method='GET', body=None, headers=None, status=200):
        result = self.signed(route, method, body, headers)
        self.assertEqual(result.status_code, status, result.get_data(as_text=True))
        self.assertEqual(result.mimetype, 'application/json')
        self.assert_contract(result.json, {'ok': bool, 'ts': int, **schema})
        self.assertEqual(result.json['ok'], status < 400)
        return result.json

    def test_contract_guard_rejects_removals_nulls_and_type_changes_but_allows_additions(self):
        self.assert_contract({'count': 1, 'extra': True}, {'count': int})
        for value in [{}, {'count': '1'}, {'count': True}, {'count': None}]:
            with self.subTest(value=value), self.assertRaises(AssertionError):
                self.assert_contract(value, {'count': int})

    def test_ping_and_status_contracts(self):
        self.response('ping', {'face': (str, NULL), 'plugin_version': str,
                              'backend_base_url': str, 'capabilities': [str]})
        readers = {'_list_network_interfaces': [], '_hardware_information': {
            'board_model': None, 'cpu_model': None, 'cpu_cores': 1, 'ram_total_mb': None},
            '_get_name': 'Fixture', '_get_allow_pwnagotchlink_pairing': False,
            '_has_backend_auth_token': False, '_is_local_mode': False,
            '_get_pwnagotchi_version': '2.9.5.8', '_get_enabled_plugins_count': 1,
            '_get_main_whitelist_count': 0, '_get_cpu_frequency_mhz': None,
            '_get_power_supply_type': 'usb'}
        with ExitStack() as stack:
            for name, value in readers.items():
                stack.enter_context(patch.object(self.plugin, name, return_value=value))
            self.response('status', {'name': str, 'is_pairing_allowed': bool,
                'has_backend_token': bool, 'local_mode': bool, 'network_interfaces_count': int,
                'whitelist_count': int, 'wlan_detected': bool, 'pwnagotchi_version': str,
                'plugin_version': str, 'backend_base_url': str, 'enabled_plugins_count': int,
                'gps': GPS, 'power_supply_type': str, 'board_model': (str, NULL),
                'cpu_model': (str, NULL), 'cpu_cores': (int, NULL),
                'cpu_frequency_mhz': (int, float, NULL), 'ram_total_mb': (int, float, NULL),
                'handshakes_dir': str})

    def test_gps_unavailable_and_phone_disable_json_contracts(self):
        gps = self.response('gps', {'gps': GPS})['gps']
        self.assertIsNone(gps['detected'])
        self.assertEqual(gps['state'], 'unavailable')
        self.assertNotIn('latitude', gps)
        result = self.signed('gps')
        self.assertEqual(result.headers['Cache-Control'], 'no-store')
        body = self.response('gps/phone', {'enabled': bool}, 'POST',
                             json.dumps({'enabled': False}), self.csrf_headers())
        self.assertFalse(body['enabled'])

    def test_receiver_fix_preserves_numeric_coordinates_and_timestamp_units(self):
        now = 1795003200
        self.plugin.on_bcap_gps_new(None, {'data': {
            'Updated': '2026-11-18T12:00:00Z', 'Latitude': 0.0, 'Longitude': 0.0,
            'Altitude': 180, 'FixQuality': '1', 'NumSatellites': 7, 'HDOP': 1.2}})
        with patch('time.time', return_value=now):
            body = self.response('gps', {'gps': {**GPS, 'latitude': NUMBER,
                'longitude': NUMBER, 'altitude': NUMBER, 'satellites': int, 'hdop': NUMBER}})
        self.assertTrue(body['gps']['detected'])
        self.assertEqual(body['gps']['state'], 'fix')
        self.assertEqual(body['gps']['latitude'], 0.0)
        self.assertEqual(body['gps']['longitude'], 0.0)
        self.assertEqual(body['gps']['updated_at'], now)

    def test_handshake_list_detail_delta_and_pagination_share_the_contract(self):
        listing = self.response('handshakes', {'handshakes': [HANDSHAKE],
                               'sync_cursor': int, 'sync_generation': str})
        self.assertEqual(len(listing['handshakes']), 1)
        detail = self.response('handshake/' + self.filename, {'handshake': HANDSHAKE})
        self.assertEqual(detail['handshake'], listing['handshakes'][0])
        delta = self.response('handshakes/changes?cursor=0&limit=1', {
            'changes': [{'revision': int, 'operation': str, 'filename': str, 'handshake': HANDSHAKE}],
            'next_cursor': int, 'has_more': bool, 'reset_required': bool, 'sync_generation': str})
        self.assertEqual(len(delta['changes']), 1)
        self.assertEqual(delta['changes'][0]['operation'], 'upsert')
        self.assertEqual(delta['changes'][0]['handshake'], detail['handshake'])
        page = self.response('handshakes?limit=1&offset=0', {'handshakes': [HANDSHAKE],
            'sync_cursor': int, 'sync_generation': str, 'snapshot_token': str,
            'total': int, 'offset': int, 'has_more': bool})
        self.assertEqual(page['handshakes'], listing['handshakes'])
        self.assertEqual(page['sync_generation'], listing['sync_generation'])
        continuation = self.response('handshakes?limit=1&offset=1&snapshot_token=' + page['snapshot_token'],
                      {'handshakes': [], 'total': int, 'offset': int, 'has_more': bool})
        self.assertEqual(continuation['handshakes'], [])
        self.assertFalse(continuation['has_more'])
        self.response('handshakes?limit=0', {'error': str}, status=400)
        expired = self.response('handshakes?limit=1&snapshot_token=expired', {'error': str}, status=410)
        self.assertEqual(expired['error'], 'snapshot_expired')

    def test_mutation_ack_and_errors_remain_decodable(self):
        with patch.object(self.plugin, '_schedule_reboot') as reboot:
            body = self.response('reboot', {'scheduled': bool, 'rebooting': bool},
                                 'POST', '{}', self.csrf_headers())
            self.assertTrue(body['scheduled'])
            self.assertTrue(body['rebooting'])
            reboot.assert_called_once_with()
        error = self.response('reboot', {'error': str}, status=405)
        self.assertEqual(error['error'], 'method_not_allowed')
        error = self.response('gps/phone', {'error': str}, 'POST', '{}', self.csrf_headers(), status=400)
        self.assertEqual(error['error'], 'invalid_gps')

    def test_initial_sse_event_names_framing_and_payload_contract(self):
        self.plugin._synchronize_handshake_index()
        with self.app.test_request_context('/plugins/pwnagotchlink/stream'):
            result = self.plugin._stream_response()
            self.assertEqual(result.mimetype, 'text/event-stream')
            self.assertEqual(result.headers['Cache-Control'], 'no-cache')
            iterator = iter(result.response)
            try:
                for name, schema in [('stream_info', {'capabilities': [str], 'handshake_journal': {
                    'generation': str, 'cursor': int, 'is_current': bool}}),
                    ('receiver_gps_updated', GPS)]:
                    frame = next(iterator)
                    self.assertTrue(frame.startswith('event: ' + name + '\ndata: '))
                    self.assertTrue(frame.endswith('\n\n'))
                    body = json.loads(frame.split('\ndata: ', 1)[1])
                    self.assert_contract(body, {'session': int, 'ts': int, **schema})
            finally:
                result.close()
