import json
import os
from pathlib import Path
from unittest.mock import patch

import tomlkit
from flask import Flask, request
from test_capture_metadata import module


from configuration_support import CONFIG, ConfigurationTestCase


class ConfigurationTests(ConfigurationTestCase):
    def save(self, changes, revision=None, acknowledged=True, confirmed=None):
        payload = dict(revision=revision or self.revision, changes=changes, acknowledge_sensitive=acknowledged)
        if confirmed is not None:
            payload["confirmed_sensitive_paths"] = confirmed
        response = self.signed('config/save', 'POST', self.envelope(payload), self.csrf_headers())
        return response.get_json(), response.status_code

    def set_value(self, path, value, kind='integer'):
        return dict(operation='set', path=path, type=kind, value=value)

    def test_snapshot_hides_secrets_plugins_and_whitelist_and_marks_risk(self):
        with self.app.test_request_context(method='GET'):
            response, status = self.plugin._handle_get_configuration(request)
            data = response.get_json()
        self.assertEqual(status, 200)
        self.assertNotIn('not-exported', json.dumps(data))
        self.assertNotIn('local', json.dumps(data))
        self.assertFalse(any(s['path'][:2] == ['main', 'plugins'] for s in data['sections']))
        main = next(s for s in data['sections'] if s['path'] == ['main'])
        command = next(e for e in main['entries'] if e['key'] == 'mon_start_cmd')
        self.assertTrue(command['sensitive'])
        self.assertTrue(command['editable'])
        self.assertFalse(next(e for e in main['entries'] if e['key'] == 'name')['sensitive'])
        web = next(s for s in data['sections'] if s['path'] == ['ui', 'web'])
        self.assertFalse(next(e for e in web['entries'] if e['key'] == 'password')['editable'])

    def test_batch_preserves_comments_backup_and_never_mutates_runtime(self):
        runtime = {'main': {'name': 'original'}}
        with patch.object(module.pwnagotchi, 'config', runtime, create=True):
            body, status = self.save([
                self.set_value(['main', 'name'], 'updated', 'string'),
                dict(operation='section', path=['custom']),
                self.set_value(['custom', 'flag'], 'true', 'boolean'),
            ])
        self.assertEqual(status, 200, body)
        self.assertTrue(body['requires_restart'])
        self.assertIn('# preserve my comments', self.path.read_text())
        self.assertEqual(Path(str(self.path) + '.pwnagotchlink.bak').read_text(), CONFIG)
        self.assertEqual(runtime['main']['name'], 'original')
        self.assertEqual(tomlkit.parse(self.path.read_text())['custom']['flag'], True)

    def test_every_failure_leaves_file_unchanged(self):
        invalid = [
            [self.set_value(['main', 'name'], 'valid', 'string'), self.set_value(['personality', 'recon_time'], '-1')],
            [self.set_value(['main', 'plugins', 'pwnagotchlink', 'enabled'], 'false', 'boolean')],
            [self.set_value(['main', 'whitelist'], '[]', 'string_array')],
            [self.set_value(['ui', 'web', 'password'], '123', 'integer')],
            [self.set_value(['personality', 'recon_time'], 'true', 'boolean')],
            [self.set_value(['personality', 'channels'], '[999]', 'number_array')],
            [self.set_value(['main', 'name'], 'bad hostname', 'string')],
            [dict(operation='section', path=['main', 'plugins', 'new'])],
            [dict(operation='delete', path=['main', 'iface'])],
            [self.set_value(['personality', 'recon_time'], 'NaN', 'float')],
        ]
        for changes in invalid:
            with self.subTest(changes=changes):
                _, status = self.save(changes, acknowledged=True)
                self.assertEqual(status, 400)
                self.assertEqual(self.path.read_text(), CONFIG)

    def test_sensitive_acknowledgement_and_stale_revision(self):
        changes = [self.set_value(['main', 'mon_start_cmd'], '/usr/bin/new', 'string')]
        body, status = self.save(changes, acknowledged=False)
        self.assertEqual(body['error'], 'sensitive_confirmation_required')
        self.assertEqual(status, 400)
        self.assertEqual(self.path.read_text(), CONFIG)
        self.assertEqual(self.save(changes, acknowledged=True, confirmed=['main.mon_start_cmd'])[1], 200)
        self.assertEqual(self.save(changes, acknowledged=True, confirmed=['main.mon_start_cmd'])[1], 409)

    def test_disk_failure_leaves_live_file_intact(self):
        with patch.object(module.os, 'replace', side_effect=OSError('simulated failure')):
            _, status = self.save([self.set_value(['main', 'name'], 'valid', 'string')])
        self.assertEqual(status, 500)
        self.assertEqual(self.path.read_text(), CONFIG)

    def test_plugin_edit_does_not_overwrite_other_pending_edits(self):
        self.assertEqual(self.save([self.set_value(['main', 'name'], 'updated', 'string')])[1], 200)
        with self.app.test_request_context(method='POST', json=dict(plugin='example', key='value', type='integer', value='2')):
            response, status = self.plugin._handle_set_plugin_config(request)
        self.assertEqual(status, 200, response.get_json())
        saved = tomlkit.parse(self.path.read_text())
        self.assertEqual(saved['main']['name'], 'updated')
        self.assertEqual(saved['main']['plugins']['example']['value'], 2)
        self.assertIn('# preserve my comments', self.path.read_text())
        with self.app.test_request_context(method='POST', json=dict(plugin='pwnagotchlink', key='enabled', type='boolean', value='false')):
            self.assertEqual(self.plugin._handle_set_plugin_config(request)[1], 400)

    def test_configuration_routes_require_hmac_and_reject_wrong_method(self):
        with self.app.test_request_context('/plugins/pwnagotchlink/config'):
            response, status = self.plugin.on_webhook('config', request)
        self.assertEqual(status, 401)
        self.assertEqual(self.signed('config/save').status_code, 405)

    def test_query_limit_and_no_cache(self):
        self.assertEqual(self.signed('config/save', 'POST', 'x' * (24 * 1024 + 1)).status_code, 413)
        with self.app.test_request_context():
            response, _ = self.plugin._handle_get_configuration(request)
            self.assertEqual(response.headers['Cache-Control'], 'no-store')

    def test_unsupported_nested_values_do_not_leak_secrets(self):
        document = tomlkit.parse(CONFIG + '\n[[custom.items]]\npassword = "hidden-nested-secret"\n')
        with self.app.app_context():
            result = self.plugin._config_snapshot(document, b'fixture')
        self.assertNotIn('hidden-nested-secret', json.dumps(result))

    def test_live_file_replace_failure_preserves_original_and_backup(self):
        replace = os.replace
        def fail_live(source, target):
            if str(target) == str(self.path):
                raise OSError('simulated live replace failure')
            replace(source, target)
        with patch.object(module.os, 'replace', side_effect=fail_live):
            _, status = self.save([self.set_value(['main', 'name'], 'valid', 'string')])
        self.assertEqual(status, 500)
        self.assertEqual(self.path.read_text(), CONFIG)
        self.assertEqual(Path(str(self.path) + '.pwnagotchlink.bak').read_text(), CONFIG)
