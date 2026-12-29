import base64
import json
from pathlib import Path
from unittest.mock import patch

from flask import Flask, request
import tomlkit

from configuration_support import CONFIG, module, ConfigurationTestCase


class ConfigurationSecurityTests(ConfigurationTestCase):
    def test_debug_header_and_unpaired_empty_signature_never_authorize(self):
        self.assertEqual(self.client.get('/plugins/pwnagotchlink/config', headers={'bypass-auth': 'true'}).status_code, 401)
        with patch.object(self.plugin, '_get_registered_auth_token', return_value=None):
            response = self.client.get('/plugins/pwnagotchlink/config', headers={
                'X-PwnagotchLink-Timestamp': str(self.plugin._now_ts()),
                'X-PwnagotchLink-Nonce': 'fixture-nonce', 'X-PwnagotchLink-Signature': ' '})
            self.assertEqual(response.status_code, 401)

    def test_encrypted_save_redacts_secret_and_restricts_backup_permissions(self):
        payload = self.payload([{'operation': 'set', 'path': ['ui', 'web', 'password'],
                                 'type': 'string', 'value': 'replacement-secret'}], ['ui', 'web'])
        response = self.signed('config/save', 'POST', self.envelope(payload), self.csrf_headers())
        self.assertEqual(response.status_code, 200, response.json)
        self.assertNotIn('replacement-secret', response.text)
        self.assertNotIn('not-exported', response.text)
        self.assertEqual(tomlkit.parse(self.path.read_text())['ui']['web']['password'], 'replacement-secret')
        backup = Path(str(self.path) + '.pwnagotchlink.bak')
        self.assertEqual(backup.read_text(), CONFIG)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')

    def test_csrf_cookie_ciphertext_and_destination_are_required(self):
        payload = self.payload([{'operation': 'set', 'path': ['main', 'name'], 'type': 'string', 'value': 'updated'}])
        headers = self.csrf_headers()
        body = self.envelope(payload)
        wrong = self.envelope(payload, plugin='other')
        changed = json.loads(body)
        raw = bytearray(base64.b64decode(changed['sealed']))
        raw[-1] ^= 1
        changed['sealed'] = base64.b64encode(raw).decode()
        cases = [(body, {'Content-Type': 'application/json'}, self.client),
                 (body, headers, self.app.test_client()), (wrong, headers, self.client),
                 (json.dumps(changed), headers, self.client), (json.dumps(payload), headers, self.client)]
        for envelope, supplied_headers, client in cases:
            with self.subTest(envelope=envelope[:25]):
                response = self.signed('config/save', 'POST', envelope, supplied_headers, client)
                self.assertEqual(response.status_code, 400, response.json)
                self.assertEqual(self.path.read_text(), CONFIG)

    def test_signature_replay_and_oversized_body_are_rejected(self):
        timestamp, nonce = self.plugin._now_ts(), 'fixture-nonce'
        with self.app.test_request_context('/plugins/pwnagotchlink/config/index'):
            signature = self.plugin._compute_expected_signature('config/index', request, timestamp, nonce)
        headers = {'X-PwnagotchLink-Timestamp': str(timestamp), 'X-PwnagotchLink-Nonce': nonce,
                   'X-PwnagotchLink-Signature': signature}
        self.assertEqual(self.client.get('/plugins/pwnagotchlink/config/index', headers=headers).status_code, 200)
        self.assertEqual(self.client.get('/plugins/pwnagotchlink/config/index', headers=headers).status_code, 401)
        self.assertEqual(self.client.post('/plugins/pwnagotchlink/config/save', data=b'x' * (24 * 1024 + 1)).status_code, 413)
        self.assertEqual(self.path.read_text(), CONFIG)

    def test_body_and_query_are_bound_to_the_signature(self):
        timestamp, nonce = self.plugin._now_ts(), 'fixture-body-nonce'
        original = self.envelope(self.payload([{'operation': 'set', 'path': ['main', 'name'],
                                                'type': 'string', 'value': 'original'}]))
        changed = self.envelope(self.payload([{'operation': 'set', 'path': ['main', 'name'],
                                               'type': 'string', 'value': 'modified'}]))
        headers = self.csrf_headers()
        with self.app.test_request_context('/plugins/pwnagotchlink/config/save', method='POST', data=original, headers=headers):
            signature = self.plugin._compute_expected_signature('config/save', request, timestamp, nonce)
        headers.update({'X-PwnagotchLink-Timestamp': str(timestamp), 'X-PwnagotchLink-Nonce': nonce,
                        'X-PwnagotchLink-Signature': signature})
        self.assertEqual(self.client.post('/plugins/pwnagotchlink/config/save', data=changed, headers=headers).status_code, 401)
        self.assertEqual(self.client.post('/plugins/pwnagotchlink/config/save?scope=other', data=original, headers=headers).status_code, 401)
        self.assertEqual(self.path.read_text(), CONFIG)

    def test_scope_and_revision_conflicts_leave_file_intact(self):
        changes = [{'operation': 'set', 'path': ['main', 'name'], 'type': 'string', 'value': 'updated'}]
        for scope, revision, expected in [(['ui'], None, 400), (['main'], 'stale', 409)]:
            payload = self.payload(changes, scope)
            if revision:
                payload['revision'] = revision
            response = self.signed('config/save', 'POST', self.envelope(payload), self.csrf_headers())
            self.assertEqual(response.status_code, expected, response.json)
            self.assertEqual(self.path.read_text(), CONFIG)

    def test_index_includes_policy_without_reading_secret_values(self):
        response = self.signed('config/index', headers={'X-PwnagotchLink-Config-Transport': 'sealed-v1'})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['policy']['secure_transport'])
        self.assertIn('password', response.json['policy']['secret_keys'])
        self.assertNotIn('not-exported', response.text)

    def test_plugin_secret_save_uses_its_own_destination_and_masks_the_response(self):
        payload = self.payload([{'operation': 'set', 'path': ['api_key'], 'type': 'string', 'value': 'plugin-secret'}], [])
        response = self.signed('plugins/config/save?plugin=example', 'POST',
                               self.envelope(payload, 'plugins/config/save', 'example'), self.csrf_headers())
        self.assertEqual(response.status_code, 200, response.json)
        self.assertNotIn('plugin-secret', response.text)
        saved = tomlkit.parse(self.path.read_text())
        self.assertEqual(saved['main']['plugins']['example']['api_key'], 'plugin-secret')
        self.assertEqual(saved['ui']['web']['password'], 'not-exported')

    def test_whitelist_scope_preserves_exact_ssids_and_excludes_siblings(self):
        names = [' local ', 'réseau', '"quoted"\\SSID']
        payload = self.payload([{'operation': 'set', 'path': ['main', 'whitelist'],
                                 'type': 'string_array', 'value': json.dumps(names)}], ['main', 'whitelist'])
        response = self.signed('config/save', 'POST', self.envelope(payload), self.csrf_headers())
        self.assertEqual(response.status_code, 200, response.json)
        self.assertEqual(response.json['sections'][0]['entries'][0]['value'], names)
        self.assertEqual([entry['key'] for entry in response.json['sections'][0]['entries']], ['whitelist'])
        self.assertEqual(tomlkit.parse(self.path.read_text())['main']['whitelist'], names)
        self.assertEqual(tomlkit.parse(self.path.read_text())['main']['name'], 'pwnagotchi')

    def test_restart_post_works_with_the_hosts_global_csrf_protection(self):
        self.app.config['WTF_CSRF_CHECK_DEFAULT'] = True
        with patch.object(self.plugin, '_schedule_restart_in_mode') as restart, \
                patch.object(self.plugin, '_forget_live_activity_state') as forget:
            headers = self.csrf_headers()
            self.assertEqual(self.signed('restart?mode=auto').status_code, 405)
            self.assertEqual(self.signed('restart', 'POST', json.dumps({'mode': 'manu'}),
                                         {'Content-Type': 'application/json'}).status_code, 400)
            restart.assert_not_called()
            forget.assert_not_called()
            response = self.signed('restart', 'POST', json.dumps({'mode': 'manu'}), headers)
            self.assertEqual(response.status_code, 200, response.json)
            restart.assert_called_once_with('MANU')
            self.assertTrue(response.json['restarting'])

    def test_delete_post_validates_csrf_before_touching_capture_files(self):
        capture = Path(self.directory.name) / 'fixture.pcap'
        capture.write_bytes(b'fixture-capture')
        with patch.object(self.plugin, '_get_handshakes_dir', return_value=self.directory.name), \
                patch.object(self.plugin, '_record_handshake_delete') as record, \
                patch.object(self.plugin, '_broadcast_event'):
            headers = self.csrf_headers()
            self.assertEqual(self.signed('handshakes/delete?filename=fixture.pcap').status_code, 405)
            response = self.signed('handshakes/delete', 'POST', json.dumps({'filename': 'fixture.pcap'}),
                                   {'Content-Type': 'application/json'})
            self.assertEqual(response.status_code, 400)
            self.assertTrue(capture.exists())
            record.assert_not_called()
            response = self.signed('handshakes/delete', 'POST', json.dumps({'filename': '../fixture.pcap'}), headers)
            self.assertEqual(response.status_code, 400)
            self.assertTrue(capture.exists())
            response = self.signed('handshakes/delete', 'POST', json.dumps({'filename': 'fixture.pcap'}), headers)
            self.assertEqual(response.status_code, 200, response.json)
            self.assertFalse(capture.exists())
            record.assert_called_once_with('fixture.pcap')


    def test_numeric_arrays_and_legacy_mutations_share_validation(self):
        self.path.write_text(CONFIG + '\n[custom]\nmixed = [1, 2.5]\nfloats = [1.0, 2.0]\n')
        for key in ('mixed', 'floats'):
            payload = self.payload([{'operation': 'set', 'path': ['custom', key],
                                     'type': 'number_array', 'value': '[1, 3.5]'}])
            self.plugin._commit_configuration_changes(payload)
        before = self.path.read_bytes()
        response = self.signed('plugins/config/set', 'POST', json.dumps(dict(plugin='example', key='value',
                               type='string', value='wrong-type')), self.csrf_headers())
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.signed('plugins/config/set', 'POST', json.dumps(dict(plugin='example', key='value',
                                    type='integer', value='2')), self.csrf_headers()).status_code, 200)

    def test_unsupported_values_and_plugin_section_creation_are_rejected(self):
        cases = [([{'operation': 'section', 'path': ['child']}], 'example'),
                 ([{'operation': 'set', 'path': ['value'], 'type': 'integer', 'value': str(2**64)}], 'example'),
                 ([{'operation': 'set', 'path': ['ui', 'web', 'port'], 'type': 'integer', 'value': '65536'}], None)]
        for changes, plugin in cases:
            with self.assertRaises(ValueError):
                self.plugin._commit_configuration_changes(self.payload(changes), plugin_name=plugin)
            self.assertEqual(self.path.read_text(), CONFIG)

    def test_noop_preserves_comments_backup_and_numeric_precision(self):
        backup = Path(str(self.path) + '.pwnagotchlink.bak')
        backup.write_text('previous backup')
        self.plugin._commit_configuration_changes(self.payload([
            {'operation': 'set', 'path': ['main', 'name'], 'type': 'string', 'value': 'pwnagotchi'}]))
        self.assertEqual(self.path.read_text(), CONFIG)
        self.assertEqual(backup.read_text(), 'previous backup')
        self.assertEqual(self.plugin._plugin_config_value_type([2**53 + 1]), 'unsupported')

    def test_boolean_and_numeric_array_leaves_can_be_deleted_without_removing_tables(self):
        self.path.write_text(CONFIG + '\n[custom]\nflag = true\nnumbers = [1, 2.5]\n')
        payload = self.payload([{'operation': 'delete', 'path': ['custom', key]} for key in ('flag', 'numbers')])
        self.plugin._commit_configuration_changes(payload)
        saved = tomlkit.parse(self.path.read_text())
        self.assertEqual(dict(saved['custom']), {})
        self.assertIn('personality', saved)

    def test_pairing_disable_targets_its_own_table_and_migrates_legacy_key(self):
        content = CONFIG.replace('[main.plugins.example]\n', '[main.plugins.example]\nallow_pairing = true\n')
        content = content.replace('[main.plugins.pwnagotchlink]\n', '[main.plugins.pwnagotchlink]\nallow_pairing = true\n')
        self.path.write_text(content)
        changed, path, reason = self.plugin._disable_pairing_mode_in_config()
        self.assertTrue(changed)
        self.assertIsNone(reason)
        saved = tomlkit.parse(self.path.read_text())['main']['plugins']
        self.assertTrue(saved['example']['allow_pairing'])
        self.assertFalse(saved['pwnagotchlink']['allow_pwnagotchlink_pairing'])
        self.assertNotIn('allow_pairing', saved['pwnagotchlink'])
        self.assertEqual(Path(path + '.pwnagotchlink.bak').read_text(), content)
        before = self.path.read_bytes()
        self.assertEqual(self.plugin._disable_pairing_mode_in_config(), (False, path, None))
        self.assertEqual(self.path.read_bytes(), before)

    def test_other_plugin_pairing_flag_is_never_used_as_fallback(self):
        content = CONFIG.replace('[main.plugins.example]\n', '[main.plugins.example]\nallow_pairing = true\n')
        self.path.write_text(content)
        self.assertEqual(self.plugin._disable_pairing_mode_in_config(), (False, None, 'config_key_not_found'))
        self.assertEqual(self.path.read_text(), content)

    def test_invalid_toml_does_not_echo_source_or_modify_the_file(self):
        content = CONFIG + '\n[broken\npassword = "private-parse-fixture"'
        self.path.write_text(content)
        with self.assertRaisesRegex(ValueError, '^invalid_config_file$'):
            self.plugin._read_config_document()
        self.assertEqual(self.path.read_text(), content)
