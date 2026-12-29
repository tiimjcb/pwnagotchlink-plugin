import fcntl
import os
from pathlib import Path
from unittest.mock import patch

import tomlkit

from configuration_support import CONFIG, ConfigurationTestCase


class ConfigurationIntegrityTests(ConfigurationTestCase):
    def save_name(self, name):
        return self.plugin._commit_configuration_changes(self.payload([
            {"operation": "set", "path": ["main", "name"], "type": "string", "value": name}
        ]))

    def test_sensitive_review_must_match_every_changed_path(self):
        payload = self.payload([
            {"operation": "set", "path": ["ui", "web", "port"], "type": "integer", "value": "8081"},
            {"operation": "set", "path": ["main", "iface"], "type": "string", "value": "other"}
        ])
        for paths in (None, [], ["ui.web.port"], ["main.iface", "ui.web.address"],
                      ["main.iface", "ui.web.port", "ui.web.port"]):
            if paths is not None:
                payload["confirmed_sensitive_paths"] = paths
            with self.assertRaisesRegex(ValueError, "sensitive_confirmation_required"):
                self.plugin._commit_configuration_changes(payload)
            self.assertEqual(self.path.read_text(), CONFIG)
        payload["confirmed_sensitive_paths"] = ["main.iface", "ui.web.port"]
        self.plugin._commit_configuration_changes(payload)
        self.assertEqual(tomlkit.parse(self.path.read_text())["ui"]["web"]["port"], 8081)

    def test_backup_history_is_private_bounded_and_ordered(self):
        previous = []
        for number in range(7):
            previous.append(self.path.read_bytes())
            self.save_name("device-" + str(number))
        backups = sorted(self.path.parent.glob("config.toml.pwnagotchlink.bak*"))
        self.assertEqual(len(backups), 5)
        for backup, expected in zip(backups, reversed(previous)):
            self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
            self.assertEqual(backup.read_bytes(), expected)

    def test_writer_refuses_local_example_when_primary_is_missing(self):
        missing = self.path.parent / "missing.toml"
        self.plugin.PWNAGOTCHI_CONFIG_PATHS = (str(missing), str(self.path))
        self.assertEqual(self.plugin._read_config_document(cache=True)[0], str(self.path))
        with self.assertRaisesRegex(ValueError, "config_file_unavailable"):
            self.save_name("other")
        self.assertEqual(self.plugin._disable_pairing_mode_in_config()[2], "config_file_not_found")
        self.assertEqual(self.path.read_text(), CONFIG)
        self.assertFalse(missing.exists())

    def test_concurrent_writer_fails_without_touching_live_file(self):
        lock = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "config_conflict"):
                self.save_name("other")
        finally:
            os.close(lock)
        self.assertEqual(self.path.read_text(), CONFIG)
        self.assertFalse(Path(str(self.path) + ".pwnagotchlink.bak").exists())

    def test_external_change_during_backup_is_preserved(self):
        external = CONFIG.replace("wlan0mon", "external")
        replace = os.replace

        def edit(source, target):
            replace(source, target)
            if str(target).endswith(".bak"):
                self.path.write_text(external)

        with patch.object(os, "replace", side_effect=edit):
            with self.assertRaisesRegex(ValueError, "config_conflict"):
                self.save_name("other")
        self.assertEqual(self.path.read_text(), external)
        self.assertFalse(list(self.path.parent.glob(".pwnagotchlink-config-*")))

    def test_valid_toml_with_unrequested_changes_never_reaches_disk(self):
        dumps = tomlkit.dumps
        for before, after in [('lang = "en"', 'lang = "fr"'), ('value = 1', 'value = true'),
                              ('value = 1', 'value = 1.0'), ('name = "other"', 'name = "wrong"'),
                              ('lang = "en"', ''), ('lang = "en"', 'extra = 42\nlang = "en"')]:
            with self.subTest(after=after), patch.object(
                    tomlkit, "dumps", side_effect=lambda doc: dumps(doc).replace(before, after)):
                with self.assertRaisesRegex(ValueError, "unexpected_config_change"):
                    self.save_name("other")
                self.assertEqual(self.path.read_text(), CONFIG)
                self.assertFalse(Path(str(self.path) + ".pwnagotchlink.bak").exists())
