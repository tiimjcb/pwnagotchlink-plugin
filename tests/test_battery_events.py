from unittest.mock import Mock, patch
from types import SimpleNamespace
from configuration_support import module
from configuration_support import ConfigurationTestCase


class BatteryEventTests(ConfigurationTestCase):
    def patch_reader(self):
        reader = patch.object(self.plugin, '_init_pisugar')
        reader.start()
        self.addCleanup(reader.stop)

    def test_auto_detection_late_load_and_disable(self):
        loaded = {}
        with patch.object(module.plugins, 'loaded', loaded):
            self.assertIsNone(self.plugin._get_battery_level())
            reader = SimpleNamespace(ready=False, battery_level=0, battery_charging=False)
            loaded['pisugarx'] = SimpleNamespace(ps=reader)
            self.assertIsNone(self.plugin._get_battery_level())
            with patch.object(module.os.path, 'isdir', return_value=False):
                self.assertEqual(self.plugin._get_power_supply_type(), 'usb')
            reader.ready = True
            reader.battery_level = 42
            self.assertEqual(self.plugin._get_battery_level(), 42)
            self.assertEqual(self.plugin._get_power_supply_type(), 'battery')
            reader.battery_charging = True
            self.assertEqual(self.plugin._get_power_supply_type(), 'battery_charging')
            loaded.clear()
            self.assertIsNone(self.plugin._get_battery_level())
            with patch.object(module.os.path, 'isdir', return_value=False):
                self.assertEqual(self.plugin._get_power_supply_type(), 'usb')

    def test_plug_change_alone_updates_status_at_full_charge(self):
        reader = SimpleNamespace(ready=True, battery_level=100, battery_charging=False,
                                 get_battery_power_plugged=Mock(return_value=False))
        with patch.dict(module.plugins.loaded, {"pisugarx": SimpleNamespace(ps=reader)}), \
                patch.object(self.plugin, "_read_ui_values", side_effect=lambda *keys: keys), \
                patch.object(self.plugin, "_broadcast_event") as send:
            self.plugin._last_ui_state = self.plugin._build_ui_state()
            self.assertEqual(self.plugin._get_power_supply_type(), "battery")
            for plugged in (True, False):
                reader.get_battery_power_plugged.return_value = plugged
                self.plugin._publish_status_update_if_changed()
                self.plugin._publish_status_update_if_changed()
                send.assert_called_once()
                event, state = send.call_args.args
                self.assertEqual(event, "status_update")
                self.assertIs(state["battery_plugged"], plugged)
                self.assertEqual(state["battery"], 100)
                self.assertEqual(self.plugin._get_power_supply_type(), "battery_charging" if plugged else "battery")
                send.reset_mock()

    def test_real_battery_in_heartbeat_including_unknown(self):
        for level in (12, 0, None):
            with patch.object(self.plugin, '_get_battery_level', return_value=level):
                self.assertEqual(self.plugin._build_live_activity_payload('session-123')['battery_level'], level)

    def test_reports_both_thresholds_and_recovery_without_active_activity(self):
        self.plugin._write_backend_registration_state('backend-token')
        with patch.object(self.plugin, '_backend_post_json', return_value=({'ok': True}, None)) as backend:
            for level in (30, 19, 19, 9, 9, 50, 19):
                with patch.object(self.plugin, '_get_battery_level', return_value=level):
                    self.plugin._send_battery_update()
            self.assertEqual([c.args[1]['battery_level'] for c in backend.call_args_list], [30, 19, 9, 50, 19])
            self.assertTrue(all(c.args[0] == '/battery' for c in backend.call_args_list))
            self.assertFalse(self.plugin.live_activity_enabled)

    def test_no_battery_no_token_and_local_mode_do_not_send(self):
        with patch.object(self.plugin, '_get_battery_level', return_value=None), \
                patch.object(self.plugin, '_backend_post_json') as backend:
            self.assertFalse(self.plugin._send_battery_update())
            backend.assert_not_called()
        self.plugin._write_backend_registration_state('backend-token')
        with patch.object(self.plugin, '_get_battery_level', return_value=9), \
                patch.object(self.plugin, '_is_local_mode', return_value=True), \
                patch.object(self.plugin, '_backend_post_json') as backend:
            self.assertFalse(self.plugin._send_battery_update())
            backend.assert_not_called()

    def test_failed_delivery_is_retried(self):
        self.plugin._write_backend_registration_state('backend-token')
        with patch.object(self.plugin, '_get_battery_level', return_value=9), \
                patch.object(self.plugin, '_backend_post_json', side_effect=[(None, {'error': 'backend_unreachable'}), ({'ok': True}, None)]) as backend:
            self.assertFalse(self.plugin._send_battery_update())
            self.assertTrue(self.plugin._send_battery_update())
            self.assertEqual(backend.call_count, 2)

    def test_invalid_battery_is_unknown_not_low(self):
        self.patch_reader()
        for level in (None, -1, 101, float('nan'), True, '9'):
            self.plugin._pisugar = Mock(battery_level=level)
            self.assertIsNone(self.plugin._get_battery_level())

    def test_unready_pisugar_is_not_a_zero_percent_battery(self):
        self.patch_reader()
        self.plugin._pisugar = Mock(ready=False, battery_level=0)
        self.assertIsNone(self.plugin._get_battery_level())
        self.plugin._pisugar.ready = True
        self.assertEqual(self.plugin._get_battery_level(), 0)
