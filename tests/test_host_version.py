import importlib.util
import unittest
from unittest.mock import mock_open, patch

from test_capture_metadata import module


class HostVersionTests(unittest.TestCase):
    def load_plugin(self, version, file_version=None):
        loaded = []

        class Loader:
            def __init_subclass__(cls):
                loaded.append(cls())

        spec = importlib.util.spec_from_file_location('version_fixture', module.__file__)
        plugin = importlib.util.module_from_spec(spec)
        reader = mock_open(read_data=file_version or "")
        if file_version is None:
            reader.side_effect = FileNotFoundError
        with patch.object(module.plugins, "Plugin", Loader), patch.object(module.pwnagotchi, "__version__", version), \
                patch("builtins.open", reader):
            spec.loader.exec_module(plugin)
        return loaded, plugin

    def test_supported_versions_register_once(self):
        for version in ("2.9.5.8", "v2.9.5.8", "2.9.5.10", "2.9.6", "2.10.0", "3.0.0"):
            with self.subTest(version=version):
                loaded, plugin = self.load_plugin(version)
                self.assertEqual(len(loaded), 1)
                self.assertEqual(loaded[0]._get_pwnagotchi_version(), version)
                self.assertEqual(plugin.MIN_PWNAGOTCHI_VERSION, "2.9.5.8")

    def test_incompatible_or_unknown_version_never_registers(self):
        for version in (None, "invalid", "2.9.5", "2.9.5.7", "2.9.5.8-rc1", "2.8.11.99"):
            with self.subTest(version=version), self.assertLogs(level="WARNING") as logs:
                loaded, plugin = self.load_plugin(version)
                self.assertEqual(loaded, [])
                self.assertIn("2.9.5.8", logs.output[0])
                with self.assertRaises(RuntimeError):
                    plugin.PwnagotchLink()

    def test_file_fallback_does_not_override_an_older_running_version(self):
        loaded, _ = self.load_plugin(None, "2.9.5.8\n")
        self.assertEqual(len(loaded), 1)
        loaded, _ = self.load_plugin("2.9.5.7", "2.9.5.8")
        self.assertEqual(loaded, [])
