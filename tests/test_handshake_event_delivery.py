from contextlib import closing
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_capture_metadata import module, capture


class HandshakeEventDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.plugin = module.PwnagotchLink()
        self.plugin._load_potfile_index = lambda: set()
        self.plugin._broadcast_event = Mock()
        self.plugin._queue_backend_handshake = Mock()
        self.plugin._record_handshake_upsert = Mock()

    def test_in_place_recapture_is_counted_and_delivered_with_fresh_metadata(self):
        for append in (True, False):
            with self.subTest(append=append), tempfile.TemporaryDirectory() as directory:
                plugin = module.PwnagotchLink()
                plugin.HANDSHAKE_EVENT_DELAY = 0
                plugin._get_handshakes_dir = lambda: directory
                plugin._attach_cached_handshake_gps = Mock()
                plugin._broadcast_event = Mock()
                plugin._queue_backend_handshake = Mock()
                plugin._record_handshake_upsert = Mock()
                path = Path(directory, 'Fixture_aabbccddeeff.pcapng')
                path.write_bytes(capture())
                os.utime(path, ns=(1000000000, 1000000000))
                inode = path.stat().st_ino
                with patch.object(module.time, 'time', return_value=1000):
                    plugin.on_handshake(None, str(path), {}, {})
                first = plugin._broadcast_event.call_args.args[1]['handshake']

                if append:
                    with path.open('ab') as output:
                        output.write(capture())
                else:
                    path.write_bytes(capture(timestamps=(1700000002000000, 1700000003000000)))
                os.utime(path, ns=(2000000000, 2000000000))
                self.assertEqual(path.stat().st_ino, inode)
                with patch.object(module.time, 'time', return_value=2000):
                    plugin.on_handshake(None, str(path), {}, {})
                    with self.assertLogs(level='INFO') as logs:
                        plugin.on_handshake(None, str(path), {}, {})
                self.assertIn('reason=unchanged_capture', '\n'.join(logs.output))
                self.assertEqual(plugin._session_handshakes, 2)
                self.assertEqual(plugin._broadcast_event.call_count, 2)
                self.assertEqual(plugin._queue_backend_handshake.call_count, 2)
                self.assertEqual(plugin._attach_cached_handshake_gps.call_count, 2)
                event = plugin._broadcast_event.call_args.args[1]
                self.assertEqual(event['handshakes_session'], 2)
                self.assertEqual(event['handshake']['id'], first['id'])
                self.assertEqual(event['handshake']['captured_at'], 2000)
                self.assertEqual(event['handshake']['session'], plugin._session_id)
                meta = json.loads(Path(plugin._meta_path_for_pcap(str(path))).read_text())
                self.assertEqual(meta['captured_at'], 2000)

    def test_in_place_recapture_invalidates_only_the_old_pending_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            self.plugin._get_handshakes_dir = lambda: directory
            path = Path(directory, 'Fixture_aabbccddeeff.pcapng')
            path.write_bytes(capture())
            with patch.object(module.threading, 'Timer') as timer:
                self.plugin.on_handshake(None, str(path), {}, {})
                old_delivery = timer.call_args.args[1]
                with path.open('ab') as output:
                    output.write(capture())
                self.plugin.on_handshake(None, str(path), {}, {})
                new_delivery = timer.call_args.args[1]
                old_delivery()
                self.plugin._broadcast_event.assert_not_called()
                new_delivery()
                self.plugin._broadcast_event.assert_called_once()
                self.assertEqual(self.plugin._broadcast_event.call_args.args[1]['handshakes_session'], 2)

    def test_missing_capture_retries_without_flask_application_context(self):
        with tempfile.TemporaryDirectory() as directory:
            self.plugin._get_handshakes_dir = lambda: directory
            with patch.object(module.threading, 'Timer') as timer:
                self.plugin._publish_handshake_event(1, 'Fixture_aabbccddeeff.pcapng', 'Fixture', wait=False)
                timer.return_value.start.assert_called_once()
                self.plugin._broadcast_event.assert_not_called()
                Path(directory, 'Fixture_aabbccddeeff.pcapng').write_bytes(capture())
                timer.call_args.args[1]()
                self.assertEqual(self.plugin._broadcast_event.call_args.args[0], 'new_handshake')
                self.plugin._queue_backend_handshake.assert_called_once()

    def test_capture_logs_include_metadata_and_explicit_gps_presence(self):
        for gps in (None, {'source': 'iphone'}):
            with self.subTest(gps=gps), tempfile.TemporaryDirectory() as directory:
                plugin = module.PwnagotchLink()
                plugin.HANDSHAKE_EVENT_DELAY = 0
                plugin._get_handshakes_dir = lambda: directory
                plugin._attach_cached_handshake_gps = Mock()
                plugin._queue_backend_handshake = Mock()
                plugin._record_handshake_upsert = Mock()
                name = 'Fixture_aabbccddeeff.pcapng'
                path = Path(directory, name)
                path.write_bytes(capture())
                plugin._build_handshake_entry = Mock(return_value={'filename': name, 'gps': gps})
                with self.assertLogs(level='INFO') as logs:
                    plugin.on_handshake(None, str(path), {}, {})
                messages = '\n'.join(logs.output)
                self.assertIn('handshake metadata written: filename=' + name, messages)
                self.assertIn('broadcasting new_handshake for ' + name, messages)
                self.assertIn('gps=' + ('iphone' if gps else 'none'), messages)

    def test_backend_logs_report_actual_notification_outcomes(self):
        self.plugin._get_backend_auth_token = lambda: 'fixture-backend'
        outcomes = [
            {'ok': True, 'notification_sent': True, 'apns_id': 'fixture-apns'},
            {'ok': True, 'notification_sent': False, 'live_activity_updated': True},
            {'ok': True, 'notification_sent': False, 'reason': 'notifications_unavailable'},
        ]
        for outcome in outcomes:
            with self.subTest(outcome=outcome):
                self.plugin._backend_post_json = Mock(return_value=(outcome, None))
                with self.assertLogs(level='INFO') as logs:
                    self.assertTrue(self.plugin._notify_backend_handshake({'filename': 'fixture.pcapng'}))
                messages = '\n'.join(logs.output)
                self.assertIn('requesting handshake notification via backend:', messages)
                self.assertIn('notification_sent=' + str(outcome['notification_sent']), messages)
                if 'reason' in outcome:
                    self.assertIn('reason=notifications_unavailable', messages)
                if 'live_activity_updated' in outcome:
                    self.assertIn('live_activity_updated=True', messages)

    def test_unchanged_reconciliations_stay_quiet_at_info_level(self):
        with tempfile.TemporaryDirectory() as directory:
            plugin = module.PwnagotchLink()
            plugin.SYNC_DB_PATH = str(Path(directory, 'sync.sqlite3'))
            plugin._get_handshakes_dir = lambda: directory
            plugin._get_potfile_path = lambda: str(Path(directory, 'missing.potfile'))
            Path(directory, 'Fixture_aabbccddeeff.pcapng').write_bytes(capture())
            with self.assertLogs(level='INFO') as logs:
                plugin._synchronize_handshake_index(force=True)
            self.assertIn('handshake index updated: upserts=1 deleted=0', '\n'.join(logs.output))
            with self.assertNoLogs(level='INFO'):
                plugin._synchronize_handshake_index()
                plugin._synchronize_handshake_index(force=True)

    def test_index_failure_does_not_suppress_capture_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            self.plugin._get_handshakes_dir = lambda: directory
            name = 'Fixture_aabbccddeeff.pcapng'
            Path(directory, name).write_bytes(capture())
            self.plugin._record_handshake_upsert.side_effect = OSError('index unavailable')
            self.plugin._publish_handshake_event(1, name, 'Fixture', wait=False)
            self.assertEqual(self.plugin._broadcast_event.call_args.args[0], 'new_handshake')
            self.plugin._queue_backend_handshake.assert_called_once()

    def test_delayed_delivery_cannot_publish_a_deleted_and_recaptured_file(self):
        with tempfile.TemporaryDirectory() as directory:
            self.plugin._get_handshakes_dir = lambda: directory
            name = 'Fixture_aabbccddeeff.pcapng'
            path = Path(directory, name)
            path.write_bytes(capture())
            with patch.object(module.threading, 'Timer') as timer:
                self.plugin.on_handshake(None, str(path), {}, {})
                old_delivery = timer.call_args.args[1]
                self.plugin.on_handshake(None, str(path), {}, {})
                self.assertEqual(self.plugin._session_handshakes, 1)
                # Keep the first inode alive, so replacement cannot reuse it.
                path.rename(Path(directory, 'old.pcapng'))
                path.write_bytes(capture())
                self.plugin.on_handshake(None, str(path), {}, {})
                new_delivery = timer.call_args.args[1]
                self.assertEqual(self.plugin._session_handshakes, 2)
                old_delivery()
                self.plugin._broadcast_event.assert_not_called()
                new_delivery()
                self.plugin._broadcast_event.assert_called_once()
                self.assertEqual(self.plugin._broadcast_event.call_args.args[1]['handshakes_session'], 2)

    def test_exhausted_delivery_does_not_suppress_a_later_valid_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            self.plugin._get_handshakes_dir = lambda: directory
            self.plugin.HANDSHAKE_EVENT_DELAY = 0
            name = 'Fixture_aabbccddeeff.pcapng'
            path = Path(directory, name)
            self.plugin.on_handshake(None, str(path), {}, {})
            self.assertNotIn(name, self.plugin._session_capture_names)
            path.write_bytes(capture())
            self.plugin.on_handshake(None, str(path), {}, {})
            self.plugin._broadcast_event.assert_called_once()

    def test_capture_broadcast_precedes_any_sync_database_write(self):
        with tempfile.TemporaryDirectory() as directory:
            self.plugin._get_handshakes_dir = lambda: directory
            name = 'Fixture_aabbccddeeff.pcapng'
            Path(directory, name).write_bytes(capture())
            def record(handshake):
                self.plugin._broadcast_event.assert_called_once()
            self.plugin._record_handshake_upsert.side_effect = record
            self.plugin._publish_handshake_event(1, name, 'Fixture', wait=False)

    def test_background_reconciliation_does_not_hold_the_live_state_lock(self):
        import threading
        entered = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        def reconcile():
            entered.set()
            release.wait(2)
            finished.set()
        self.plugin._synchronize_handshake_index = reconcile
        try:
            self.plugin._schedule_handshake_reconciliation()
            self.assertTrue(entered.wait(1))
            self.assertTrue(self.plugin._lock.acquire(timeout=0.1))
            self.plugin._lock.release()
            self.plugin._schedule_handshake_reconciliation()  # Coalesces another subscriber's request.
        finally:
            release.set()
            self.assertTrue(finished.wait(1))

    def test_unchanged_indexed_captures_do_not_get_reanalyzed_after_cache_eviction(self):
        with tempfile.TemporaryDirectory() as directory:
            plugin = module.PwnagotchLink()
            plugin.SYNC_DB_PATH = str(Path(directory, 'sync.sqlite3'))
            plugin._get_handshakes_dir = lambda: directory
            plugin._get_potfile_path = lambda: str(Path(directory, 'missing.potfile'))
            name = 'Fixture_aabbccddeeff.pcapng'
            Path(directory, name).write_bytes(capture())
            plugin._synchronize_handshake_index(force=True)
            plugin._capture_metadata_cache.clear()
            # Force the periodic reconciliation branch, without forcing a full rebuild.
            with closing(plugin._open_handshake_sync_store()) as connection, connection:
                plugin._set_sync_state_value(connection, 'handshake_last_reconcile_at', 0)
            with patch.object(plugin, '_build_handshake_entry', wraps=plugin._build_handshake_entry) as build:
                plugin._synchronize_handshake_index()
                build.assert_not_called()
                Path(directory, name).write_bytes(capture(timestamps=(1000000,)))
                with closing(plugin._open_handshake_sync_store()) as connection, connection:
                    plugin._set_sync_state_value(connection, 'handshake_last_reconcile_at', 0)
                plugin._synchronize_handshake_index()
                build.assert_called_once()

    def test_evicted_full_subscriber_is_closed_instead_of_becoming_a_zombie(self):
        self.plugin.SUBSCRIBER_QUEUE_SIZE = 2
        subscriber_id, subscriber_queue = self.plugin._add_subscriber()
        subscriber_queue.put_nowait({"event": "status_update"})
        subscriber_queue.put_nowait({"event": "status_update"})
        # Use the real broadcaster rather than setUp's mock.
        module.PwnagotchLink._broadcast_event(self.plugin, "new_handshake", {})
        self.assertNotIn(subscriber_id, self.plugin._subscribers)
        self.assertIsNone(subscriber_queue.get_nowait())
        self.assertTrue(subscriber_queue.empty())
