import unittest
from unittest.mock import Mock, patch
from test_capture_metadata import module


class RuntimeReadCachesTests(unittest.TestCase):
    def test_http_ping_does_not_wait_for_the_outbound_probe_and_coalesces_it(self):
        plugin = module.PwnagotchLink()
        now = [10.0]
        with patch.object(module.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(module.threading, 'Thread') as worker, \
                patch.object(plugin, '_has_internet_access', return_value=True) as probe:
            self.assertFalse(plugin._cached_internet_access())
            self.assertFalse(plugin._cached_internet_access())
            probe.assert_not_called()
            self.assertEqual(worker.call_count, 1)
            worker.call_args.kwargs['target']()
            self.assertTrue(plugin._cached_internet_access())
            self.assertEqual(probe.call_count, 1)
            now[0] += 11
            self.assertTrue(plugin._cached_internet_access())
            self.assertEqual(worker.call_count, 2)

    def test_network_cache_is_short_lived_and_never_returns_its_mutable_storage(self):
        plugin = module.PwnagotchLink()
        now = [10.0]
        with patch.object(module.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(plugin, '_read_network_interfaces', return_value=[{'name': 'usb0', 'ipv4_addresses': ['one']}]) as read:
            first = plugin._list_network_interfaces()
            first[0]['ipv4_addresses'].append('not cached')
            self.assertEqual(plugin._list_network_interfaces()[0]['ipv4_addresses'], ['one'])
            self.assertEqual(read.call_count, 1)
            plugin._list_network_interfaces(force=True)
            self.assertEqual(read.call_count, 2)
            now[0] += 3
            plugin._list_network_interfaces()
            self.assertEqual(read.call_count, 3)

    def test_immutable_hardware_is_read_once_but_unknown_startup_values_are_retried(self):
        plugin = module.PwnagotchLink()
        now = [10.0]
        with patch.object(module.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(plugin, '_get_board_model', side_effect=[None, 'Pi']) as board, \
                patch.object(plugin, '_get_cpu_model', return_value='ARM'), \
                patch.object(plugin, '_get_cpu_cores', return_value=4), \
                patch.object(plugin, '_get_ram_total_mb', return_value=512):
            self.assertIsNone(plugin._hardware_information()['board_model'])
            plugin._hardware_information()
            self.assertEqual(board.call_count, 1)
            now[0] += 6
            self.assertEqual(plugin._hardware_information()['board_model'], 'Pi')
            now[0] += 100
            plugin._hardware_information()
            self.assertEqual(board.call_count, 2)
