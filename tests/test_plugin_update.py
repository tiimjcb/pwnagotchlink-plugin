import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from configuration_support import ConfigurationTestCase, module


class PluginUpdateTests(ConfigurationTestCase):
    SOURCE = b'class PwnagotchLink:\n    __version__ = "1.0.0"\n    RELEASE_CHANNEL = "production"\n    BACKEND_BASE_URL = "https://api.pwnagotch.link"\n    UPDATE_REPOSITORY = "tiimjcb/pwnagotchlink-plugin"\n'

    def setUp(self):
        super().setUp()
        self.plugin.RELEASE_CHANNEL = "production"
        self.target = Path(self.directory.name) / 'plugin.py'
        self.target.write_bytes(b'# old plugin\n')
        self.target.chmod(0o644)
        self.patch_file = patch.object(module, '__file__', str(self.target))
        self.patch_file.start()
        self.addCleanup(self.patch_file.stop)

    def download(self, url, limit):
        if url.endswith('/latest'):
            return b'{"tag_name":"v1.0.0"}'
        if url.endswith('.sha256'):
            return (hashlib.sha256(self.SOURCE).hexdigest() + '  pwnagotchlink.py\n').encode()
        return self.SOURCE

    def update(self, payload):
        return self.signed('update', 'POST', json.dumps(payload), self.csrf_headers())

    def test_latest_or_explicit_tag_installs_and_restarts_once(self):
        for payload in ({}, {'tag': 'v1.0.0'}):
            with self.subTest(payload=payload), \
                    patch.object(self.plugin, '_download_update_file', side_effect=self.download), \
                    patch.object(self.plugin, '_get_mode', return_value='manu'), \
                    patch.object(self.plugin, '_schedule_restart_in_mode') as restart:
                response = self.update(payload)
                self.assertEqual(response.status_code, 200, response.json)
                self.assertEqual(self.target.read_bytes(), self.SOURCE)
                self.assertEqual(self.target.stat().st_mode & 0o777, 0o644)
                self.assertEqual(self.update(payload).status_code, 409)
                restart.assert_called_once_with('MANU')
                self.plugin._update_lock.release()

    def test_numbered_test_update_uses_common_repository_and_prerelease_catalog(self):
        tag = 'v1.0.0-test.12'
        self.SOURCE = self.SOURCE.replace(b'1.0.0', b'1.0.0-test.12').replace(
            b'production', b'preprod').replace(b'api.', b'api-preprod.')
        assets = [{'name': 'pwnagotchlink.py'}, {'name': 'pwnagotchlink.py.sha256'}]

        def download(url, limit):
            self.assertNotIn('plugin-test', url)
            if '/releases?' in url:
                entries = [dict(tag_name=t, draft=draft, prerelease=beta, assets=assets)
                           for t, draft, beta in [('v1.0.0-test.9', False, True),
                           (tag, False, True), ('v9.0.0', False, False),
                           ('v9.0.0-test.1', True, True), ('v8.0.0-test.1', False, False)]]
                return json.dumps(entries).encode()
            self.assertIn('pwnagotchlink-plugin/releases/download/' + tag + '/', url)
            return self.download(url, limit)

        with patch.object(self.plugin, '_download_update_file', side_effect=download), \
                patch.object(self.plugin, '_schedule_restart_in_mode'):
            self.assertEqual(self.update({'channel': 'production', 'tag': tag}).status_code, 400)
            for payload in ({'channel': 'preprod'}, {'channel': 'preprod', 'tag': tag}):
                response = self.update(payload)
                self.assertEqual(response.status_code, 200, response.json)
                self.assertEqual(response.json['tag'], tag)
                self.assertEqual(self.target.read_bytes(), self.SOURCE)
                self.plugin._update_lock.release()

    def test_switch_channel_requires_matching_asset(self):
        tag = 'v1.0.0-test.1'
        with patch.object(self.plugin, '_download_update_file', side_effect=self.download) as fetch, \
                patch.object(self.plugin, '_schedule_restart_in_mode') as restart:
            payload = {'tag': tag, 'channel': 'preprod'}
            self.assertEqual(self.update(payload).status_code, 502)
            restart.assert_not_called()
            self.assertIn('pwnagotchlink-plugin/releases/download/' + tag + '/', fetch.call_args.args[0])
            self.SOURCE = self.SOURCE.replace(b'1.0.0', b'1.0.0-test.1').replace(
                b'production', b'preprod').replace(b'api.', b'api-preprod.')
            self.assertEqual(self.update(payload).status_code, 200)
            restart.assert_called_once()

    def test_beta_without_a_published_candidate_does_not_install_or_restart(self):
        for data in [b'[]', b'{}', b'[{"tag_name":"v1.0.0","draft":false,"prerelease":false,"assets":[]}]']:
            with patch.object(self.plugin, '_download_update_file', return_value=data), \
                    patch.object(self.plugin, '_schedule_restart_in_mode') as restart:
                self.assertEqual(self.update({'channel': 'preprod'}).status_code, 502)
                self.assertEqual(self.target.read_bytes(), b'# old plugin\n')
                restart.assert_not_called()

    def test_invalid_assets_leave_file_untouched_and_allow_retry(self):
        for source in (b'invalid python !!!', b'class PwnagotchLink:\n __version__="2.0.0"\n'):
            with self.subTest(source=source), patch.object(self, 'SOURCE', source), \
                    patch.object(self.plugin, '_download_update_file', side_effect=self.download), \
                    patch.object(self.plugin, '_schedule_restart_in_mode') as restart:
                self.assertEqual(self.update({'tag': 'v1.0.0'}).status_code, 502)
                self.assertEqual(self.target.read_bytes(), b'# old plugin\n')
                self.assertFalse(self.plugin._update_lock.locked())
                restart.assert_not_called()

    def test_checksum_and_download_failure_do_not_restart(self):
        for failure in (ValueError('checksum mismatch'), OSError('offline')):
            with patch.object(self.plugin, '_download_update_file', side_effect=failure), \
                    patch.object(self.plugin, '_schedule_restart_in_mode') as restart:
                self.assertEqual(self.update({}).status_code, 502)
                restart.assert_not_called()
        with patch.object(self.plugin, '_download_update_file', return_value=self.SOURCE), \
                patch.object(self.plugin, '_schedule_restart_in_mode') as restart:
            self.assertEqual(self.update({'tag': 'v1.0.0'}).status_code, 502)
            self.assertEqual(self.target.read_bytes(), b'# old plugin\n')
            restart.assert_not_called()

    def test_validation_and_authentication_before_download(self):
        with patch.object(self.plugin, '_download_update_file') as download:
            for payload in ({'tag': '../evil'}, {'tag': 42}, {'repository': 'evil/repo'}, []):
                self.assertEqual(self.update(payload).status_code, 400)
            self.assertEqual(self.client.post('/plugins/pwnagotchlink/update', json={}).status_code, 401)
            self.assertEqual(self.signed('update', 'POST', '{}').status_code, 400)
            self.assertEqual(self.signed('update').status_code, 405)
            download.assert_not_called()

    def test_ping_exposes_version_without_authentication(self):
        response = self.client.get('/plugins/pwnagotchlink/ping')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['plugin_version'], self.plugin.__version__)
