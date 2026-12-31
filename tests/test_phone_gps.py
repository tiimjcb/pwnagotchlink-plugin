from contextlib import closing
import json
import os
import threading
from pathlib import Path
from unittest.mock import patch

from configuration_support import ConfigurationTestCase
from test_capture_metadata import capture, module


class PhoneGPSTests(ConfigurationTestCase):
    def setUp(self):
        super().setUp()
        self.now = 1795003200
        self.monotonic = 100.0
        self.patch_time = patch.object(module.time, 'time', side_effect=lambda: self.now)
        self.patch_monotonic = patch.object(module.time, 'monotonic', side_effect=lambda: self.monotonic)
        self.patch_time.start()
        self.patch_monotonic.start()
        self.addCleanup(self.patch_time.stop)
        self.addCleanup(self.patch_monotonic.stop)
        self.capture = self.path.parent / 'Network_aabbccddeeff.pcapng'
        self.capture.write_bytes(capture(timestamps=(self.now * 1000000,)))
        os.utime(self.capture, (self.now, self.now))
        directory = patch.object(self.plugin, '_get_handshakes_dir', return_value=str(self.path.parent))
        directory.start()
        self.addCleanup(directory.stop)

    def gps(self, **changes):
        return dict(latitude=0.0, longitude=0.0, accuracy=5.0, timestamp=self.now, **changes)

    def post(self, gps=None):
        return self.signed('gps/phone', 'POST', json.dumps(gps if gps is not None else self.gps()), self.csrf_headers())

    def attach(self):
        self.plugin._attach_cached_handshake_gps(str(self.capture))
        return self.plugin._build_handshake_entry(str(self.capture))['gps']

    def test_route_requires_post_hmac_csrf_and_returns_an_ack_without_stream(self):
        self.assertEqual(self.signed('gps/phone').status_code, 405)
        self.assertEqual(self.client.post('/plugins/pwnagotchlink/gps/phone', json=self.gps()).status_code, 401)
        self.assertEqual(self.signed('gps/phone', 'POST', json.dumps(self.gps()),
                                     {'Content-Type': 'application/json'}).status_code, 400)
        response = self.post()
        self.assertEqual(response.status_code, 200, response.json)
        self.assertTrue(response.json['accepted'])
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertFalse(self.plugin._gps_report)
        self.assertEqual(self.attach()['latitude'], 0)

    def test_validation_rejects_non_numbers_bad_ranges_accuracy_and_dates(self):
        invalid = [('latitude', True), ('latitude', '48'), ('latitude', 91), ('longitude', -181),
                   ('longitude', float('nan')), ('accuracy', -1), ('accuracy', 51), ('accuracy', None),
                   ('accuracy', False), ('altitude', True), ('altitude', float('inf')),
                   ('vertical_accuracy', -1), ('timestamp', self.now - 91), ('timestamp', self.now + 6),
                   ('timestamp', True), ('timestamp', None), ('timestamp', 1e300),
                   ('timestamp', '2026-11-18T12:00:00')]
        for key, value in invalid:
            with self.subTest(key=key, value=value):
                payload = self.gps()
                payload[key] = value
                self.assertEqual(self.post(payload).status_code, 400)
        self.assertEqual(len(self.plugin._phone_gps_history), 0)

    def test_history_is_bounded_and_duplicates_do_not_refresh_expiry(self):
        self.post()
        self.monotonic += 89
        self.assertTrue(self.post().json['duplicate'])
        self.monotonic += 2  # Even if the Pi wall clock has stopped/moved back.
        self.assertIsNone(self.attach())
        for index in range(40):
            payload = self.gps()
            payload['latitude'] = index
            self.post(payload)
        self.assertEqual(len(self.plugin._phone_gps_history), self.plugin.PHONE_GPS_HISTORY_SIZE)

    def test_receipt_does_not_make_an_old_measurement_younger(self):
        payload = self.gps()
        payload['timestamp'] -= 80
        self.post(payload)
        self.monotonic += 11
        self.assertIsNone(self.attach())

    def test_nearest_measurement_wins_and_provenance_is_persisted_separately(self):
        for offset, latitude in [(-20, 10), (-5, 20), (-50, 30)]:
            payload = self.gps()
            payload.update(timestamp=self.now + offset, latitude=latitude)
            self.post(payload)
        gps = self.attach()
        self.assertEqual(gps['latitude'], 20)
        self.assertEqual(gps['source'], 'iphone')
        self.assertEqual(gps['timestamp'], '2026-11-18T11:59:55Z')
        sidecar = Path(self.plugin._link_gps_path(str(self.capture)))
        self.assertEqual(sidecar.stat().st_mode & 0o777, 0o600)
        self.assertEqual(gps['received_at'], self.now)
        self.assertFalse(Path(self.plugin._gps_path_for_pcap(str(self.capture))).exists())
        self.assertIn(str(sidecar), list(self.plugin._related_handshake_paths(str(self.capture))))

    def test_recent_receiver_fix_has_priority_over_phone(self):
        self.post()
        self.plugin.on_bcap_gps_new(None, {'data': dict(Updated='2026-11-18T11:59:59Z',
            Latitude=42.0, Longitude=3.0, FixQuality='1')})
        self.assertEqual(self.attach()['source'], 'bettercap')
        self.assertEqual(self.attach()['latitude'], 42)

    def test_stale_receiver_falls_back_to_phone_and_native_sidecar_is_never_written(self):
        self.post()
        self.plugin.on_bcap_gps_new(None, {'data': dict(Updated='2026-11-18T11:50:00Z',
            Latitude=42.0, Longitude=3.0, FixQuality='1')})
        self.assertEqual(self.attach()['source'], 'iphone')
        native = Path(self.plugin._gps_path_for_pcap(str(self.capture)))
        contents = '{"Latitude":43,"Longitude":4,"Timestamp":"2026-11-18T12:00:00Z"}'
        native.write_text(contents)
        self.assertEqual(self.attach()['latitude'], 43)
        self.assertEqual(native.read_text(), contents)

    def test_stop_clears_only_future_capture_cache(self):
        self.post()
        gps = self.attach()
        self.assertFalse(self.post({'enabled': False}).json['enabled'])
        self.assertEqual(len(self.plugin._phone_gps_history), 0)
        self.assertEqual(self.attach(), gps)
        self.capture.unlink()
        self.capture = self.path.parent / 'Other.pcap'
        self.capture.write_bytes(capture(timestamps=(self.now * 1000000,)))
        self.assertIsNone(self.attach())

    def test_enrichment_never_replaces_receiver_or_a_better_time_match(self):
        self.post()
        self.attach()
        before = Path(self.plugin._link_gps_path(str(self.capture))).read_bytes()
        payload = self.gps()
        payload.update(timestamp=self.now + 4, latitude=20, accuracy=1)
        response = self.signed('handshake/add-gps', 'POST', json.dumps(dict(filename=self.capture.name, gps=payload)), self.csrf_headers())
        self.assertEqual(response.status_code, 200, response.json)
        self.assertFalse(response.json['updated'])
        self.assertEqual(Path(self.plugin._link_gps_path(str(self.capture))).read_bytes(), before)
        self.assertEqual(response.json['handshake']['gps']['latitude'], 0)

    def test_better_enrichment_updates_delta_and_existing_sse_without_capture_toast_event(self):
        payload = self.gps()
        payload['timestamp'] -= 20
        self.post(payload)
        self.attach()
        self.plugin._record_handshake_upsert(self.plugin._build_handshake_entry(str(self.capture)))
        with patch.object(self.plugin, '_broadcast_event') as broadcast:
            response = self.signed('handshake/add-gps', 'POST', json.dumps(dict(filename=self.capture.name, gps=self.gps())), self.csrf_headers())
        self.assertEqual(response.status_code, 200, response.json)
        self.assertTrue(response.json['updated'])
        self.assertEqual(broadcast.call_args.args[0], 'handshake_gps_updated')
        with closing(self.plugin._open_handshake_sync_store()) as connection:
            changes = connection.execute('SELECT payload_json FROM handshake_changes ORDER BY revision').fetchall()
        self.assertEqual(len(changes), 2)
        self.assertEqual(json.loads(changes[-1][0])['gps']['timestamp'], '2026-11-18T12:00:00Z')

    def test_callback_attaches_gps_before_sse_and_never_requires_a_flask_context(self):
        self.post()
        self.plugin.HANDSHAKE_EVENT_DELAY = 0
        events = []
        with patch.object(self.plugin, '_broadcast_event', side_effect=lambda kind, event: events.append((kind, event))), \
                patch.object(self.plugin, '_queue_backend_handshake'):
            self.plugin.on_handshake(None, str(self.capture), {}, {})
        new = [event for kind, event in events if kind == 'new_handshake']
        self.assertEqual(new[0]['handshake']['gps']['source'], 'iphone')

    def test_invalid_handshake_coordinates_cannot_bypass_validation(self):
        for value in (True, 91, float('nan'), float('inf')):
            gps = self.gps()
            gps['latitude'] = value
            response = self.signed('handshake/add-gps', 'POST', json.dumps(dict(filename=self.capture.name,
                gps=gps)), self.csrf_headers())
            self.assertEqual(response.status_code, 400)

    def test_handshake_gps_requires_measurement_time_and_accuracy(self):
        for route in ('handshake/add-gps', 'handshakes/add-gps'):
            for field in ('timestamp', 'accuracy'):
                with self.subTest(route=route, field=field):
                    gps = self.gps()
                    del gps[field]
                    response = self.signed(route, 'POST', json.dumps(dict(filename=self.capture.name, gps=gps)), self.csrf_headers())
                    self.assertEqual(response.status_code, 400, response.json)
                    self.assertEqual(response.json['error'], 'invalid_gps')
        self.assertFalse(Path(self.plugin._link_gps_path(str(self.capture))).exists())

    def test_partial_then_complete_native_gps_updates_one_row_and_delta_without_scan(self):
        self.post()
        self.plugin.HANDSHAKE_EVENT_DELAY = 0
        self.plugin._handshake_snapshot()
        self.addCleanup(self.plugin.on_unload, None)
        native = Path(self.plugin._gps_path_for_pcap(str(self.capture)))
        updated = threading.Event()
        events = []

        def observe(event, payload):
            if event == 'handshake_gps_updated':
                events.append(payload)
                updated.set()

        with patch.object(self.plugin, '_queue_backend_handshake'), \
                patch.object(self.plugin, '_broadcast_event', side_effect=observe), \
                patch.object(self.plugin, '_capture_paths', side_effect=AssertionError('unexpected scan')):
            self.plugin.on_handshake(None, str(self.capture), {}, {})
            initial, cursor, _ = self.plugin._handshake_snapshot()
            self.assertEqual(initial[0]['gps']['source'], 'iphone')
            native.write_text('{"Latitude":43,')
            _, _, token, fingerprint = self.plugin._gps_rechecks[self.capture.name]
            self.assertFalse(self.plugin._refresh_late_gps(self.capture.name, token, fingerprint))
            self.assertFalse(events)
            native.write_text('{"Latitude":43,"Longitude":4,"Timestamp":"2026-11-18T12:00:00Z"}')
            with self.plugin._gps_recheck_condition:
                self.monotonic += 3
                self.plugin._gps_recheck_condition.notify()
            self.assertTrue(updated.wait(1))
            self.assertTrue(self.plugin._refresh_late_gps(self.capture.name, token, fingerprint))
            delta = self.signed('handshakes/changes?cursor=' + str(cursor)).json
            self.assertEqual(len(delta['changes']), 1)
            gps = delta['changes'][0]['handshake']['gps']
            self.assertEqual(gps['latitude'], 43)
            self.assertEqual(events, [{'filename': self.capture.name, 'gps': gps}])

    def test_late_gps_respects_manual_edit_and_ignores_replaced_capture(self):
        self.plugin.HANDSHAKE_EVENT_DELAY = 0
        self.addCleanup(self.plugin.on_unload, None)
        with patch.object(self.plugin, '_queue_backend_handshake'):
            self.plugin.on_handshake(None, str(self.capture), {}, {})
        _, _, token, fingerprint = self.plugin._gps_rechecks[self.capture.name]
        native = Path(self.plugin._gps_path_for_pcap(str(self.capture)))
        native.write_text('{"Latitude":43,"Longitude":4}')
        response = self.signed('handshake/set-location', 'POST', json.dumps({
            'filename': self.capture.name, 'gps': {'latitude': 45, 'longitude': 2}
        }), self.csrf_headers())
        self.assertEqual(response.status_code, 200)
        with patch.object(self.plugin, '_record_handshake_upsert') as write:
            self.assertTrue(self.plugin._refresh_late_gps(self.capture.name, token, fingerprint))
            self.capture.write_bytes(b'replacement')
            self.assertTrue(self.plugin._refresh_late_gps(self.capture.name, token, fingerprint))
            write.assert_not_called()

    def test_force_refreshes_native_sidecar_arriving_after_capture(self):
        self.post()
        self.attach()
        initial = self.plugin._list_handshakes()[0]
        self.assertEqual(initial['gps']['source'], 'iphone')
        native = Path(self.plugin._gps_path_for_pcap(str(self.capture)))
        native.write_text('{"Latitude":43,"Longitude":4,"Timestamp":"2026-11-18T12:00:00Z"}')
        self.now += 31
        with patch.object(self.plugin, '_broadcast_event') as broadcast:
            result = self.plugin._list_handshakes(force=True)[0]
        self.assertEqual(result['gps']['latitude'], 43)
        broadcast.assert_called_once_with('handshake_updated', {'filename': self.capture.name})

    def test_received_positions_and_successful_handshake_writes_are_logged(self):
        with self.assertLogs(level='INFO') as received:
            self.post()
            self.post()
        messages = '\n'.join(received.output)
        self.assertIn('phone GPS received: accuracy_m=5.0', messages)
        self.assertIn('measured_at=2026-11-18T12:00:00Z', messages)
        self.assertIn('duplicate=False', messages)
        self.assertIn('duplicate=True', messages)
        with self.assertLogs(level='INFO') as attached:
            self.attach()
            self.attach()  # A no-op must not claim a second successful write.
        additions = [line for line in attached.output if 'handshake GPS added:' in line]
        self.assertEqual(len(additions), 1)
        self.assertIn('filename=' + self.capture.name, additions[0])
        self.assertIn('source=iphone', additions[0])
        self.assertNotIn('lat=', messages + additions[0])
        self.assertNotIn('lon=', messages + additions[0])
        self.assertIn('capture_offset_s=0.0', additions[0])

    def test_gps_added_immediately_after_sse_is_not_overwritten_by_capture_indexing(self):
        replies = []

        def receive(kind, event):
            if kind == 'new_handshake':
                replies.append(self.signed('handshake/add-gps', 'POST', json.dumps({
                    'filename': self.capture.name, 'gps': self.gps(),
                }), self.csrf_headers()))

        with patch.object(self.plugin, '_broadcast_event', side_effect=receive), \
                patch.object(self.plugin, '_queue_backend_handshake'):
            self.plugin._publish_handshake_event(1, self.capture.name, 'Freebox', wait=False)

        self.assertEqual(replies[0].status_code, 200, replies[0].json)
        self.assertTrue(replies[0].json['updated'])
        with closing(self.plugin._open_handshake_sync_store()) as connection:
            indexed = json.loads(connection.execute('SELECT payload_json FROM handshake_index').fetchone()[0])
            latest = json.loads(connection.execute(
                'SELECT payload_json FROM handshake_changes ORDER BY revision DESC LIMIT 1').fetchone()[0])
        self.assertEqual(indexed['gps'], replies[0].json['handshake']['gps'])
        self.assertEqual(latest['gps'], indexed['gps'])

    def test_recapture_refreshes_old_metadata_before_selecting_gps(self):
        meta_path = self.capture.with_suffix('.meta.pwnagotchlink.json')
        meta_path.write_text(json.dumps({'captured_at': self.now - 100000, 'session': 1, 'ssid': 'Freebox'}))
        before = self.plugin._build_handshake_entry(str(self.capture))
        self.post()
        self.plugin.HANDSHAKE_EVENT_DELAY = 0
        with patch.object(self.plugin, '_broadcast_event') as broadcast, \
                patch.object(self.plugin, '_queue_backend_handshake'):
            self.plugin.on_handshake(None, str(self.capture), {}, {})
        event = broadcast.call_args.args[1]['handshake']
        self.assertEqual(event['id'], before['id'])
        self.assertEqual(event['captured_at'], self.now)
        self.assertNotIn('session', event)
        self.assertEqual(json.loads(meta_path.read_text())['session'], 1)
        self.assertEqual(event['gps']['source'], 'iphone')

    def test_live_activity_reports_phone_freshness_without_refreshing_an_old_measurement(self):
        with patch.object(self.plugin, '_get_gps_snapshot', return_value={'detected': True, 'state': 'no_fix'}):
            self.assertEqual(self.plugin._live_activity_gps_state(),
                             {'phone_gps_active': False, 'receiver_gps_active': True})
            self.post()
            self.assertTrue(self.plugin._live_activity_gps_state()['phone_gps_active'])
            self.monotonic += 89
            self.post()  # A retransmission must not extend GPS availability.
            self.monotonic += 2
            self.assertFalse(self.plugin._live_activity_gps_state()['phone_gps_active'])

    def test_live_activity_gps_availability_clears_when_phone_sharing_stops(self):
        with patch.object(self.plugin, '_get_gps_snapshot', return_value={'detected': None}):
            self.post()
            self.assertTrue(self.plugin._live_activity_gps_state()['phone_gps_active'])
            self.post({'enabled': False})
            self.assertEqual(self.plugin._live_activity_gps_state(),
                             {'phone_gps_active': False, 'receiver_gps_active': None})

    def test_live_activity_heartbeat_contains_only_source_flags_and_capture_reports_real_gps(self):
        with patch.object(self.plugin, '_get_gps_snapshot', return_value={'detected': True}), \
                patch.object(self.plugin, '_get_handshakes_total', return_value=2), \
                patch.object(self.plugin, '_is_wlan0_missing', return_value=False):
            self.post()
            heartbeat = self.plugin._build_live_activity_payload('session-example')
            self.assertTrue(heartbeat['phone_gps_active'])
            self.assertTrue(heartbeat['receiver_gps_active'])
            for key in ('latitude', 'longitude', 'gps', 'accuracy'):
                self.assertNotIn(key, heartbeat)
        with patch.object(self.plugin, '_get_backend_auth_token', return_value='test-backend-token'), \
                patch.object(self.plugin, '_backend_post_json', return_value=({'ok': True}, None)) as send:
            for gps, expected in [(None, False), ({'latitude': 0, 'longitude': 0}, True),
                                  ({'latitude': 100, 'longitude': 0}, False)]:
                self.plugin._notify_backend_handshake({'filename': 'example.pcapng', 'gps': gps})
                payload = send.call_args.args[1]
                self.assertEqual(payload['has_gps'], expected)
                self.assertNotIn('gps', payload)
                self.assertNotIn('latitude', payload)
