import unittest
from unittest.mock import mock_open, patch
from test_capture_metadata import module


class CPUModelTests(unittest.TestCase):
    def read_model(self, cpuinfo):
        with patch('builtins.open', mock_open(read_data=cpuinfo)):
            return module.PwnagotchLink()._get_cpu_model()

    def test_arm64_processor_index_does_not_hide_model_name(self):
        self.assertEqual(self.read_model(
            'processor\t: 0\nmodel name\t: ARMv8 Processor rev 4 (v8l)\n'
            'processor\t: 1\nHardware\t: BCM2835\n'), 'ARMv8 Processor rev 4 (v8l)')

    def test_model_name_has_priority_independent_of_field_order(self):
        self.assertEqual(self.read_model(
            'Hardware : BCM2835\nProcessor : ARMv7 Processor rev 4\n'
            'model name : ARM Cortex-A53\n'), 'ARM Cortex-A53')

    def test_legacy_text_processor_is_preserved(self):
        self.assertEqual(self.read_model(
            'processor : 0\nProcessor : ARMv6-compatible processor rev 7 (v6l)\n'
            'Hardware : BCM2835\n'), 'ARMv6-compatible processor rev 7 (v6l)')

    def test_hardware_is_fallback_when_no_cpu_name_exists(self):
        self.assertEqual(self.read_model('processor : 0\nHardware : BCM2835\n'), 'BCM2835')

    def test_numeric_indices_and_empty_fields_never_become_cpu_models(self):
        for content in ('processor : 0\nprocessor : 1\n', 'model name : \n', ''):
            self.assertIsNone(self.read_model(content))

    def test_unreadable_cpuinfo_returns_no_model(self):
        with patch('builtins.open', side_effect=OSError('unavailable')):
            self.assertIsNone(module.PwnagotchLink()._get_cpu_model())
