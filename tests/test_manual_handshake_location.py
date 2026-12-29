from contextlib import closing
import json
import os
from pathlib import Path
import time
from unittest.mock import patch

from configuration_support import ConfigurationTestCase
from test_capture_metadata import capture


class ManualHandshakeLocationTests(ConfigurationTestCase):
    def setUp(self):
        super().setUp()
        self.capture = self.path.parent / 'Old_aabbccddeeff.pcapng'
        self.capture.write_bytes(capture())
        os.utime(self.capture, (1700000000, 1700000000))
        self.plugin._get_handshakes_dir = lambda: str(self.path.parent)
        self.plugin._get_potfile_path = lambda: str(self.path.parent / 'missing.potfile')

    def save(self, latitude=45.0, longitude=5.0):
        return self.signed('handshake/set-location', 'POST', json.dumps({
            'filename': self.capture.name, 'gps': {'latitude': latitude, 'longitude': longitude}
        }), self.csrf_headers())

    def test_manual_location_requires_post_authentication_and_csrf(self):
        self.assertEqual(self.signed('handshake/set-location').status_code, 405)
        self.assertEqual(self.client.post('/plugins/pwnagotchlink/handshake/set-location', json={}).status_code, 401)
        self.assertEqual(self.signed('handshake/set-location', 'POST', '{}',
            {'Content-Type': 'application/json'}).status_code, 400)

    def test_old_capture_can_be_added_and_edited_without_inventing_measurement_quality(self):
        original = self.capture.read_bytes()
        native = Path(self.plugin._gps_path_for_pcap(str(self.capture)))
        native.write_text(json.dumps({'Latitude': 1, 'Longitude': 2}))
        native_bytes = native.read_bytes()
        self.plugin._synchronize_handshake_index()
        with patch.object(self.plugin, '_broadcast_event') as broadcast:
            first = self.save()
            second = self.save(46, 6)
        self.assertEqual(first.status_code, 200, first.json)
        self.assertEqual(second.status_code, 200, second.json)
        self.assertTrue(second.json['updated'])
        self.assertEqual(second.json['handshake']['gps']['source'], 'manual')
        self.assertIsNone(second.json['gps']['timestamp'])
        self.assertIsNone(second.json['gps']['accuracy'])
        self.assertEqual(native.read_bytes(), native_bytes)
        self.assertEqual(self.capture.read_bytes(), original)
        self.assertEqual(broadcast.call_count, 2)
        self.assertTrue(all(call.args[0] == 'handshake_gps_updated' for call in broadcast.call_args_list))
        sidecar = Path(self.plugin._link_gps_path(str(self.capture)))
        self.assertEqual(sidecar.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(sidecar.read_text())['source'], 'manual')
        snapshot = self.plugin._list_handshakes(force=True)
        self.assertEqual(snapshot[0]['gps']['latitude'], 46)
        with closing(self.plugin._open_handshake_sync_store()) as connection:
            latest = json.loads(connection.execute(
                'SELECT payload_json FROM handshake_changes ORDER BY revision DESC LIMIT 1').fetchone()[0])
        self.assertEqual(latest['gps'], second.json['handshake']['gps'])
        detail = self.signed('handshake/' + self.capture.name)
        self.assertEqual(detail.json['handshake']['gps'], latest['gps'])

    def test_automatic_measurement_cannot_replace_a_manual_correction(self):
        now = time.time()
        os.utime(self.capture, (now, now))
        self.assertEqual(self.save().status_code, 200)
        response = self.signed('handshake/add-gps', 'POST', json.dumps({
            'filename': self.capture.name,
            'gps': {'latitude': 0, 'longitude': 0, 'accuracy': 0, 'timestamp': now, 'source': 'manual'}
        }), self.csrf_headers())
        self.assertEqual(response.status_code, 200, response.json)
        self.assertFalse(response.json['updated'])
        self.assertEqual(response.json['handshake']['gps']['latitude'], 45)
        self.assertEqual(response.json['handshake']['gps']['source'], 'manual')

    def test_invalid_coordinates_and_missing_captures_are_rejected(self):
        for latitude, longitude in [(True, 0), ('45', 0), (None, 0), (91, 0),
                                    (0, 181), (float('nan'), 0), (0, float('inf'))]:
            with self.subTest(latitude=latitude, longitude=longitude):
                self.assertEqual(self.save(latitude, longitude).status_code, 400)
        self.assertFalse(Path(self.plugin._link_gps_path(str(self.capture))).exists())
        self.capture.unlink()
        self.assertEqual(self.save().status_code, 404)
