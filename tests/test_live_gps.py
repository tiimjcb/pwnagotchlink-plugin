import unittest
from unittest.mock import Mock, patch
from test_capture_metadata import module


class LiveGPSTests(unittest.TestCase):
    def setUp(self):
        self.plugin = module.PwnagotchLink()
        self.report = dict(Updated='2026-11-18T12:00:00Z', Latitude=0.0, Longitude=0.0,
                           Altitude=180, FixQuality='1', NumSatellites=7, HDOP=1.2)
        self.now = 1795003200  # 2026-11-18T12:00:00Z

    def normalize(self, **changes):
        report = dict(self.report, **changes)
        with patch.object(module.time, 'time', return_value=self.now):
            return self.plugin._normalize_live_gps(report)

    def test_zero_coordinates_are_valid_with_a_recent_fix(self):
        result = self.normalize()
        self.assertTrue(result['detected'])
        self.assertEqual(result['state'], 'fix')
        self.assertEqual(result['latitude'], 0)
        self.assertEqual(result['satellites'], 7)

    def test_receiver_without_fix_is_still_detected_without_default_coordinates(self):
        result = self.normalize(FixQuality='0')
        self.assertTrue(result['detected'])
        self.assertEqual(result['state'], 'no_fix')
        self.assertNotIn('latitude', result)

    def test_stale_and_future_reports_do_not_claim_a_live_receiver(self):
        for timestamp in ('2026-11-18T11:50:00Z', '2026-11-18T12:10:00Z'):
            result = self.normalize(Updated=timestamp)
            self.assertIsNone(result['detected'])
            self.assertEqual(result['state'], 'stale')

    def test_default_or_manually_set_coordinates_are_not_receiver_evidence(self):
        for changes in (dict(Updated='0001-01-01T00:00:00Z'), dict(FixQuality='')):
            self.assertFalse(self.normalize(**changes)['detected'])
        self.assertFalse(self.plugin._normalize_live_gps({})['detected'])

    def test_nonfinite_or_invalid_coordinates_cannot_be_a_fix(self):
        for value in (True, float('nan'), float('inf'), 91):
            self.assertEqual(self.normalize(Latitude=value)['state'], 'no_fix')

    def test_agent_event_is_reused_without_network_or_hardware_access(self):
        self.plugin.on_bcap_gps_new(None, {"data": self.report})
        with patch.object(module, 'urlopen', side_effect=AssertionError('No network reads')):
            with patch.object(module.time, 'time', return_value=self.now):
                self.assertTrue(self.plugin._get_gps_snapshot()['detected'])
        # Keep an independent copy, not a reference to the event payload.
        self.report['FixQuality'] = '0'
        with patch.object(module.time, 'time', return_value=self.now):
            self.assertEqual(self.plugin._get_gps_snapshot()['state'], 'fix')

    def test_gpsd_without_fix_or_gps_time_is_detected_from_recent_event(self):
        self.plugin.on_bcap_gps_new(None, {"data": {"FixQuality": "NoFix"}})
        self.assertTrue(self.plugin._get_gps_snapshot()['detected'])
        self.assertEqual(self.plugin._get_gps_snapshot()['state'], 'no_fix')
        self.plugin._gps_received_at -= 20
        self.assertIsNone(self.plugin._get_gps_snapshot()['detected'])

    def test_no_agent_is_unknown_not_absent(self):
        self.assertIsNone(self.plugin._get_gps_snapshot()['detected'])

    def test_native_reader_can_be_detected_before_first_fix(self):
        native = Mock(running=True, options={"device": "/dev/ttyUSB0"})
        with patch.object(module.plugins, 'loaded', {'gps': native}, create=True):
            with patch.object(module.os.path, 'exists', return_value=True):
                result = self.plugin._get_gps_snapshot()
                self.assertTrue(result['detected'])
                self.assertEqual(result['state'], 'no_fix')
            with patch.object(module.os.path, 'exists', return_value=False):
                self.assertIsNone(self.plugin._get_gps_snapshot()['detected'])


from configuration_support import ConfigurationTestCase


class LiveGPSRouteTests(ConfigurationTestCase):
    def test_gps_read_is_authenticated_and_not_cacheable(self):
        self.assertEqual(self.client.get('/plugins/pwnagotchlink/gps').status_code, 401)
        response = self.signed('gps')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['ok'])
        self.assertIn('detected', response.json['gps'])
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertEqual(self.signed('gps', 'POST').status_code, 405)
