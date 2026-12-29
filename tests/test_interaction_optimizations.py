import json
from pathlib import Path
from unittest.mock import Mock, patch

from configuration_support import ConfigurationTestCase, module


class InteractionOptimizationsTests(ConfigurationTestCase):
    def test_journal_negotiation_requires_a_current_reconciled_index(self):
        directory = Path(self.directory.name) / 'captures'
        directory.mkdir()
        potfile = Path(self.directory.name) / 'test.potfile'
        potfile.write_text('')
        self.plugin.SYNC_DB_PATH = str(Path(self.directory.name) / 'sync.sqlite3')
        with patch.object(self.plugin, '_get_handshakes_dir', return_value=str(directory)), \
                patch.object(self.plugin, '_get_potfile_path', return_value=str(potfile)):
            self.assertFalse(self.plugin._stream_info()['handshake_journal']['is_current'])
            self.plugin._synchronize_handshake_index(wait=True)
            journal = self.plugin._stream_info()['handshake_journal']
            self.assertTrue(journal['is_current'])
            self.assertEqual(journal['cursor'], 0)
            self.plugin._handshake_reconcile_lock.acquire()
            try:
                self.assertFalse(self.plugin._stream_info()['handshake_journal']['is_current'])
            finally:
                self.plugin._handshake_reconcile_lock.release()
            (directory / 'new.pcap').write_bytes(b'capture')
            self.assertFalse(self.plugin._stream_info()['handshake_journal']['is_current'])

    def test_receiver_gps_is_sampled_once_for_all_subscribers_and_only_changes_publish(self):
        now = [10.0]
        with patch.object(module.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(self.plugin, '_get_gps_snapshot', return_value={'state': 'no_fix'}) as read, \
                patch.object(self.plugin, '_broadcast_event') as publish:
            self.plugin._publish_receiver_gps_if_changed()
            self.plugin._publish_receiver_gps_if_changed()
            self.assertEqual(read.call_count, 1)
            now[0] += 3
            self.plugin._publish_receiver_gps_if_changed()
            self.assertEqual(publish.call_count, 1)
            now[0] += 3
            read.return_value = {'state': 'stale'}
            self.plugin._publish_receiver_gps_if_changed()
            self.assertEqual(publish.call_args.args, ('receiver_gps_updated', {'state': 'stale'}))

    def test_configuration_catalogue_is_cached_by_revision_and_plugin_membership(self):
        _, raw, document = self.plugin._read_config_document(cache=True)
        document = Mock(wraps=document)
        self.plugin._configuration_index(document, raw)
        result = self.plugin._configuration_index(document, raw, 'recon')
        self.assertEqual(document.unwrap.call_count, 1)
        self.assertNotIn('not-exported', json.dumps(result))
        result['categories'].clear()
        self.assertTrue(self.plugin._configuration_index(document, raw, 'recon')['categories'])
        self.plugin._configuration_index(document, raw + b'\n')
        self.assertEqual(document.unwrap.call_count, 2)
        with patch.dict(module.plugins.loaded, {'new_plugin': object()}):
            self.plugin._configuration_index(document, raw + b'\n')
            self.assertEqual(document.unwrap.call_count, 3)

    def test_update_job_is_idempotent_and_status_is_read_only(self):
        self.plugin.RELEASE_CHANNEL = "production"
        job_id = 'a' * 32
        payload = json.dumps({'tag': 'v1.0.0', 'prepare': True, 'request_id': job_id})
        result = {'ok': True, 'tag': 'v1.0.0', 'restarting': True, 'sha256': 'fixture'}
        with patch.object(module.threading, 'Thread') as worker, \
                patch.object(self.plugin, '_install_update', return_value=result) as install, \
                patch.object(self.plugin, '_schedule_restart_in_mode') as restart:
            for _ in range(2):
                response = self.signed('update', 'POST', payload, self.csrf_headers())
                self.assertEqual(response.status_code, 202)
            self.assertEqual(worker.call_count, 1)
            install.assert_not_called()
            self.assertEqual(self.signed('update-status?job_id=' + job_id).status_code, 202)
            worker.call_args.kwargs['target']()
            response = self.signed('update-status?job_id=' + job_id)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json['state'], 'installed')
            self.assertEqual(self.signed('update', 'POST', payload, self.csrf_headers()).status_code, 200)
            install.assert_called_once_with('v1.0.0', 'production')
            restart.assert_called_once()
            self.assertEqual(self.client.get('/plugins/pwnagotchlink/update-status?job_id=' + job_id).status_code, 401)
            self.assertTrue(self.plugin._update_lock.locked())

    def test_failed_update_job_keeps_failure_for_its_id_and_releases_the_install_lock(self):
        self.plugin.RELEASE_CHANNEL = "production"
        job_id = 'b' * 32
        payload = json.dumps({'tag': 'v1.0.0', 'prepare': True, 'request_id': job_id})
        with patch.object(module.threading, 'Thread') as worker, \
                patch.object(self.plugin, '_install_update', side_effect=ValueError('invalid release')) as install:
            self.assertEqual(self.signed('update', 'POST', payload, self.csrf_headers()).status_code, 202)
            worker.call_args.kwargs['target']()
            self.assertFalse(self.plugin._update_lock.locked())
            self.assertEqual(self.signed('update', 'POST', payload, self.csrf_headers()).status_code, 502)
            self.assertEqual(install.call_count, 1)
