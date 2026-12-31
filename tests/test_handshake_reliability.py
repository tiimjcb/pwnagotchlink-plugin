from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
from unittest.mock import patch

from configuration_support import ConfigurationTestCase
from test_capture_metadata import capture, module


class HandshakeReliabilityTests(ConfigurationTestCase):
    def setUp(self):
        super().setUp()
        self.captures = self.path.parent / 'captures'
        self.captures.mkdir()
        self.plugin._get_handshakes_dir = lambda: str(self.captures)
        self.first = self.captures / 'First_aabbccddeeff.pcapng'
        self.first.write_bytes(capture())

    def wait_for_prepared_snapshot(self, token):
        for _ in range(200):
            response = self.signed('handshakes?prepare=true&limit=25&snapshot_token=' + token)
            if response.status_code != 202:
                return response
            time.sleep(0.005)
        self.fail('snapshot preparation did not finish')

    def test_boot_and_status_never_walk_the_capture_directory(self):
        with patch.object(self.plugin, "_capture_paths") as walk, \
                patch.object(self.plugin, "_init_pisugar"), patch.object(self.plugin, "_start_battery_monitor"), \
                patch.object(self.plugin, "_arm_live_activity_boot_resume"), \
                patch.object(self.plugin, "_has_internet_access", return_value=False):
            self.addCleanup(self.plugin.on_unload, None)
            self.plugin.on_ready(None)
            self.plugin._get_handshakes_total()
            self.plugin._stream_info()
            walk.assert_not_called()

    def test_only_first_snapshot_and_explicit_force_walk_the_directory(self):
        with patch.object(self.plugin, "_capture_paths", wraps=self.plugin._capture_paths) as walk:
            self.assertTrue(self.signed("handshakes/changes?cursor=0").json["reset_required"])
            walk.assert_not_called()
            self.plugin._handshake_snapshot(wait=True)
            self.assertEqual(walk.call_count, 1)
            with closing(self.plugin._open_handshake_sync_store()) as db, db:
                self.plugin._set_sync_state_value(db, "handshake_last_reconcile_at", 1)
            (self.captures / "External_112233445566.pcapng").write_bytes(capture())
            self.assertFalse(self.signed("handshakes/changes?cursor=0").json["reset_required"])
            self.assertEqual(len(self.plugin._handshake_snapshot(wait=True)[0]), 1)
            self.assertEqual(walk.call_count, 1)
            self.plugin._capture_metadata_cache.clear()
            with patch.object(self.plugin, "_build_handshake_entry", wraps=self.plugin._build_handshake_entry) as build:
                self.assertEqual(len(self.plugin._handshake_snapshot(force=True, wait=True)[0]), 2)
                self.assertEqual(build.call_count, 1)
            self.assertEqual(walk.call_count, 2)

    def test_live_entry_is_journaled_without_subscribers_before_next_snapshot(self):
        _, cursor, generation = self.plugin._handshake_snapshot(wait=True)
        self.assertEqual(self.plugin._get_handshakes_total(), 1)
        second = self.captures / "Second_112233445566.pcapng"
        second.write_bytes(capture())
        self.plugin.HANDSHAKE_EVENT_DELAY = 0
        with patch.object(self.plugin, "_queue_backend_handshake"):
            self.plugin.on_handshake(None, str(second), {}, {})
        self.assertEqual(self.plugin._get_handshakes_total(), 2)
        with closing(self.plugin._open_handshake_sync_store()) as db:
            row = db.execute("SELECT payload_json FROM handshake_index WHERE filename=?", (second.name,)).fetchone()
            self.assertEqual(json.loads(row[0])["filename"], second.name)
            self.assertGreater(db.execute("SELECT MAX(revision) FROM handshake_changes").fetchone()[0], cursor)
        with patch.object(self.plugin, "_build_handshake_entry", side_effect=AssertionError("unexpected rebuild")):
            items, _, current = self.plugin._handshake_snapshot(wait=True)
            self.assertEqual(len(items), 2)
            self.assertEqual(current, generation)

    def test_preparation_waits_for_existing_scan_without_blocking_http(self):
        self.plugin._handshake_reconcile_lock.acquire()
        try:
            first = self.signed('handshakes?prepare=true&force=true&limit=25')
            self.assertEqual(first.status_code, 202, first.json)
            token = first.json['snapshot_token']
            again = self.signed('handshakes?prepare=true&force=true&limit=25')
            self.assertEqual(again.status_code, 202)
            self.assertEqual(again.json['snapshot_token'], token)
        finally:
            self.plugin._handshake_reconcile_lock.release()
        completed = self.wait_for_prepared_snapshot(token)
        self.assertEqual(completed.status_code, 200, completed.json)
        self.assertEqual(completed.json['total'], 1)

    def test_preparation_reports_real_file_count_before_first_page(self):
        entered, release = threading.Event(), threading.Event()
        build = self.plugin._build_handshake_entry
        def delayed(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(3))
            return build(*args, **kwargs)
        with patch.object(self.plugin, "_build_handshake_entry", side_effect=delayed):
            first = self.signed("handshakes?prepare=true&force=true&limit=25")
            token = first.json["snapshot_token"]
            try:
                self.assertTrue(entered.wait(2))
                url = "handshakes?prepare=true&limit=25&snapshot_token=" + token
                report = self.signed(url).json
                self.assertEqual(report["preparation_phase"], "scanning")
                self.assertEqual(report["preparation_completed"], 0)
                self.assertEqual(report["preparation_total"], 1)
                self.assertEqual(self.signed(url).json["preparation_progress"], report["preparation_progress"])
            finally:
                release.set()
            self.assertEqual(self.wait_for_prepared_snapshot(token).json["total"], 1)

    def test_preparation_is_shared_across_polling_and_repeated_force_requests(self):
        entered = threading.Event()
        release = threading.Event()
        def build(force=False, wait=False):
            self.assertTrue(force)
            self.assertTrue(wait)
            entered.set()
            self.assertTrue(release.wait(2))
            return [], 7, 'fixed'
        with patch.object(self.plugin, '_handshake_snapshot', side_effect=build) as scan:
            try:
                first = self.signed('handshakes?prepare=true&force=true&limit=25')
                self.assertEqual(first.status_code, 202)
                self.assertTrue(entered.wait(1))
                token = first.json['snapshot_token']
                for _ in range(3):
                    response = self.signed('handshakes?prepare=true&limit=25&snapshot_token=' + token)
                    self.assertEqual(response.status_code, 202)
                self.assertEqual(scan.call_count, 1)
            finally:
                release.set()
            completed = self.wait_for_prepared_snapshot(token)
            self.assertEqual(completed.status_code, 200, completed.json)
            self.assertEqual(completed.json['sync_cursor'], 7)
            self.assertEqual(scan.call_count, 1)

    def test_paged_snapshot_is_frozen_and_reused_without_rescanning(self):
        items = [{"id": str(i), "filename": str(i) + ".pcapng"} for i in range(5)]
        with patch.object(self.plugin, '_handshake_snapshot', return_value=(items, 7, 'generation')) as build:
            first = self.signed('handshakes?limit=2&offset=0')
            self.assertEqual(first.status_code, 200, first.json)
            token = first.json['snapshot_token']
            second = self.signed('handshakes?limit=2&offset=2&snapshot_token=' + token)
            last = self.signed('handshakes?limit=2&offset=4&snapshot_token=' + token)
            build.assert_called_once_with(force=False)
        self.assertEqual(first.json['total'], 5)
        self.assertTrue(second.json['has_more'])
        self.assertFalse(last.json['has_more'])
        self.assertEqual(first.json['handshakes'] + second.json['handshakes'] + last.json['handshakes'], items)
        self.assertEqual(last.json['sync_cursor'], 7)
        self.assertEqual(last.json['sync_generation'], 'generation')

    def test_adaptive_snapshot_uses_frozen_total_and_renews_idle_timeout(self):
        for total, size in [(499, 25), (500, 50), (999, 50), (1000, 250), (9999, 250), (10000, 750), (56000, 750)]:
            with self.subTest(total=total), patch.object(self.plugin, "_handshake_snapshot",
                    return_value=([{"id": "test"}] * total, 7, "fixed")), patch.object(module.time, "monotonic") as clock:
                clock.return_value = 100
                first = self.signed("handshakes?limit=25&adaptive=true").json
                self.assertEqual(first["page_size"], size)
                self.assertEqual(len(first["handshakes"]), size)
                url = "handshakes?limit=%d&snapshot_token=%s&offset=" % (size, first["snapshot_token"])
                for i in range(1, min(7, total // size)):
                    clock.return_value += 110
                    page = self.signed(url + str(i * size))
                    self.assertEqual(page.status_code, 200)
                    self.assertEqual(page.json["offset"], i * size)
                clock.return_value += 121
                self.assertEqual(self.signed(url + str(size)).status_code, 410)

    def test_paged_snapshot_expiry_and_bad_parameters(self):
        response = self.signed('handshakes?limit=2&snapshot_token=expired')
        self.assertEqual(response.status_code, 410)
        for query in ['limit=0', 'limit=751', 'limit=no', 'limit=2&offset=-1', 'limit=2&offset=1']:
            self.assertEqual(self.signed('handshakes?' + query).status_code, 400)
        with patch.object(self.plugin, '_handshake_snapshot', return_value=([], 0, 'empty')):
            response = self.signed('handshakes?limit=100')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['total'], 0)
        self.assertFalse(response.json['has_more'])
        token = response.json['snapshot_token']
        with self.plugin._lock:
            self.plugin._handshake_snapshots[token] = (0, [], 0, 'empty')
        self.assertEqual(self.signed('handshakes?limit=100&snapshot_token=' + token).status_code, 410)

    def test_snapshot_cursor_cannot_skip_a_concurrent_capture(self):
        self.plugin._synchronize_handshake_index()
        second = self.captures / 'Second_112233445566.pcapng'
        fired = []
        plugin = self.plugin
        connect = sqlite3.connect

        class InterleavingConnection(sqlite3.Connection):
            def execute(self, sql, *args):
                cursor = super().execute(sql, *args)
                if sql == 'SELECT COUNT(*) FROM handshake_index' and not fired:
                    fired.append(True)
                    second.write_bytes(capture())
                    plugin._record_handshake_upsert(plugin._build_handshake_entry(str(second)))
                return cursor

        with patch.object(module.sqlite3, 'connect', side_effect=lambda *a, **kw: connect(*a, **kw, factory=InterleavingConnection)), \
                patch.object(plugin, '_synchronize_handshake_index'):
            response = self.signed('handshakes')
        self.assertEqual(response.status_code, 200, response.json)
        self.assertEqual(len(response.json['handshakes']), 1)
        self.assertEqual(response.json['sync_cursor'], 1)
        with closing(plugin._open_handshake_sync_store()) as connection:
            self.assertEqual(connection.execute('SELECT MAX(revision) FROM handshake_changes').fetchone()[0], 2)

    def test_corrupt_snapshot_is_an_error_not_an_empty_success(self):
        self.plugin._synchronize_handshake_index()
        with closing(self.plugin._open_handshake_sync_store()) as connection, connection:
            connection.execute("UPDATE handshake_index SET payload_json = 'broken json'")
        with patch.object(self.plugin, '_synchronize_handshake_index'):
            response = self.signed('handshakes')
        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.json['ok'])
        self.assertNotIn('handshakes', response.json)

    def test_read_requests_close_all_sqlite_connections(self):
        connect = sqlite3.connect
        connections = []

        class TrackedConnection(sqlite3.Connection):
            was_closed = False
            def close(self):
                self.was_closed = True
                super().close()

        def opened(*args, **kwargs):
            connection = connect(*args, **kwargs, factory=TrackedConnection)
            connections.append(connection)
            return connection

        with patch.object(module.sqlite3, 'connect', side_effect=opened):
            for _ in range(10):
                self.assertEqual(self.signed('handshakes').status_code, 200)
                self.assertEqual(self.signed('handshakes/changes').status_code, 200)
        self.assertTrue(connections)
        self.assertTrue(all(connection.was_closed for connection in connections))

    def test_slow_analysis_does_not_hold_the_sqlite_writer_lock(self):
        entered, release = threading.Event(), threading.Event()
        errors = []
        build = self.plugin._build_handshake_entry

        def slow(*args, **kwargs):
            entered.set()
            release.wait(2)
            return build(*args, **kwargs)

        def reconcile():
            try:
                self.plugin._synchronize_handshake_index()
            except Exception as error:
                errors.append(error)

        with patch.object(self.plugin, '_build_handshake_entry', side_effect=slow):
            worker = threading.Thread(target=reconcile)
            worker.start()
            try:
                self.assertTrue(entered.wait(1))
                acquired = self.plugin._handshake_sync_lock.acquire(timeout=0.1)
                if acquired:
                    self.plugin._handshake_sync_lock.release()
                self.assertTrue(acquired)
            finally:
                release.set()
                worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertFalse(errors)

    def test_concurrent_gps_during_analysis_survives_reconciliation(self):
        build = self.plugin._build_handshake_entry
        changed = []

        def analyze(path, **kwargs):
            item = build(path, **kwargs)
            if not changed:
                changed.append(True)
                gps = {'latitude': 45, 'longitude': 5, 'accuracy': 3, 'source': 'iphone',
                       'timestamp': item['captured_at']}
                self.plugin._save_handshake_gps(path, gps, item['captured_at'])
                self.plugin._record_handshake_upsert(build(path))
            return item

        with patch.object(self.plugin, '_build_handshake_entry', side_effect=analyze):
            self.plugin._synchronize_handshake_index()
        with closing(self.plugin._open_handshake_sync_store()) as connection:
            item = json.loads(connection.execute('SELECT payload_json FROM handshake_index').fetchone()[0])
        self.assertEqual(item['gps']['latitude'], 45)

    def test_legacy_revisions_hide_session_without_rewriting_history(self):
        item = self.plugin._list_handshakes()[0]
        self.assertNotIn("key_known", item)
        legacy = json.dumps(dict(item, session=123, key_known=True))
        with closing(self.plugin._open_handshake_sync_store()) as db, db:
            db.execute("UPDATE handshake_changes SET payload_json = ?", (legacy,))
            db.execute("UPDATE handshake_index SET payload_json = ?", (legacy,))
        self.assertEqual(self.plugin._list_handshakes()[0], item)
        self.assertEqual(self.plugin._list_handshakes(force=True)[0], item)
        delta = self.signed("handshakes/changes?cursor=0").json
        self.assertEqual(len(delta["changes"]), 1)
        self.assertEqual(delta["changes"][0]["handshake"], item)
        with closing(self.plugin._open_handshake_sync_store()) as db:
            self.assertEqual(db.execute("SELECT payload_json FROM handshake_changes").fetchone()[0], legacy)

    def test_callback_fields_survive_restart_only_for_the_same_capture(self):
        self.plugin.HANDSHAKE_EVENT_DELAY = 0
        with patch.object(self.plugin, "_queue_backend_handshake"), patch.object(self.plugin, "_broadcast_event"):
            self.plugin.on_handshake(None, str(self.first), {"ssid": "Original name", "channel": 6}, {})
        self.plugin._session_capture_names.clear()
        self.plugin._capture_metadata_cache.clear()
        self.assertFalse(self.first.with_suffix(".meta.pwnagotchlink.json").exists())
        item = self.plugin._list_handshakes(force=True)[0]
        self.assertEqual(item["ssid"], "Original name")
        self.assertEqual(item["channel"], 6)
        self.first.write_bytes(capture(timestamps=(1700000100000000,)))
        replacement = self.plugin._list_handshakes(force=True)[0]
        self.assertEqual(replacement["ssid"], "First")
        self.assertIsNone(replacement["channel"])

    def test_forced_scan_across_index_pages_only_rebuilds_changed_rows(self):
        for i in range(515):
            (self.captures / f"Page{i:03d}.pcapng").write_bytes(b"fixture")
        self.plugin._synchronize_handshake_index()
        (self.captures / "Page510.pcapng").unlink()
        (self.captures / "Page511.pcapng").write_bytes(b"updated fixture")
        (self.captures / "Page512a.pcapng").write_bytes(b"added")
        (self.captures / "Page514.pcapng").unlink()
        with patch.object(self.plugin, "_build_handshake_entry", wraps=self.plugin._build_handshake_entry) as build:
            self.plugin._synchronize_handshake_index(force=True)
        self.assertEqual(build.call_count, 2)
        with closing(self.plugin._open_handshake_sync_store()) as db:
            indexed = {row[0] for row in db.execute("SELECT filename FROM handshake_index")}
        self.assertEqual(indexed, {path.name for path in self.captures.glob("*.pcapng")})

    def test_warm_delta_does_not_analyze_or_rewrite_existing_rows(self):
        self.plugin._synchronize_handshake_index()
        with patch.object(self.plugin, '_build_handshake_entry') as build, \
                patch.object(self.plugin, '_record_handshake_upsert') as write:
            for _ in range(10):
                self.assertEqual(self.signed('handshakes/changes').status_code, 200)
        build.assert_not_called()
        write.assert_not_called()

    def test_one_capture_upsert_does_not_hide_another_new_file(self):
        self.plugin._synchronize_handshake_index()
        second = self.captures / 'Second_112233445566.pcapng'
        second.write_bytes(capture())
        self.plugin._record_handshake_upsert(self.plugin._build_handshake_entry(str(self.first)))
        entries = self.plugin._list_handshakes(force=True)
        self.assertEqual({entry['filename'] for entry in entries}, {self.first.name, second.name})

    def test_append_beyond_analysis_limit_does_not_parse_the_same_prefix_again(self):
        self.plugin.CAPTURE_ANALYSIS_MAX_BYTES = len(capture())
        self.first.write_bytes(capture() + b'x')
        with patch.object(self.plugin, '_parse_capture_metadata', wraps=self.plugin._parse_capture_metadata) as parse:
            first = self.plugin._capture_metadata(str(self.first))
            with self.first.open('ab') as target:
                target.write(b'x' * 65536)
            second = self.plugin._capture_metadata(str(self.first))
        self.assertEqual(parse.call_count, 1)
        self.assertEqual(first, second)
        self.assertTrue(second['analysis_truncated'])
        self.assertNotIn('packet_count', second)

    def test_backend_outage_keeps_only_one_sender_and_latest_pending_capture(self):
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()
        sent = []

        def notify(item):
            sent.append(item['filename'])
            if len(sent) == 1:
                entered.set()
                release.wait(2)
            else:
                finished.set()

        with patch.object(self.plugin, '_notify_backend_handshake', side_effect=notify):
            self.plugin._queue_backend_handshake({'filename': 'first'})
            try:
                self.assertTrue(entered.wait(1))
                for index in range(100):
                    self.plugin._queue_backend_handshake({'filename': str(index)})
                self.assertEqual(sent, ['first'])
            finally:
                release.set()
            self.assertTrue(finished.wait(1))
        self.assertEqual(sent, ['first', '99'])

    def test_rebuilding_the_database_changes_its_generation(self):
        first = self.signed('handshakes').json
        Path(self.plugin.SYNC_DB_PATH).unlink()
        second = self.signed('handshakes').json
        self.assertNotEqual(first['sync_generation'], second['sync_generation'])
        self.assertEqual(len(second['handshakes']), 1)
        delta = self.signed('handshakes/changes').json
        self.assertEqual(delta['sync_generation'], second['sync_generation'])

    def test_plugin_restart_preserves_durable_generation_and_cursor(self):
        first = self.plugin._handshake_snapshot()
        restarted = module.PwnagotchLink()
        restarted.SYNC_DB_PATH = self.plugin.SYNC_DB_PATH
        restarted._get_handshakes_dir = self.plugin._get_handshakes_dir
        second = restarted._handshake_snapshot()
        self.assertEqual(second[2], first[2])
        self.assertEqual(second[1], first[1])
        self.assertEqual(second[0], first[0])

    def test_force_after_restart_detects_offline_deletion_without_changing_generation(self):
        first = self.plugin._handshake_snapshot()
        self.first.unlink()
        restarted = module.PwnagotchLink()
        restarted.SYNC_DB_PATH = self.plugin.SYNC_DB_PATH
        restarted._get_handshakes_dir = self.plugin._get_handshakes_dir
        with patch.object(restarted, "_capture_paths", side_effect=AssertionError("unexpected restart scan")):
            self.assertEqual(restarted._get_handshakes_total(), 1)
            self.assertEqual(restarted._handshake_snapshot(), first)
        second = restarted._handshake_snapshot(force=True)
        self.assertEqual(restarted._get_handshakes_total(), 0)
        self.assertEqual(second[2], first[2])
        self.assertGreater(second[1], first[1])
        self.assertEqual(second[0], [])
        with closing(restarted._open_handshake_sync_store()) as connection:
            changes = connection.execute(
                "SELECT operation, filename FROM handshake_changes WHERE revision > ?",
                (first[1],),
            ).fetchall()
        self.assertEqual([(row["operation"], row["filename"]) for row in changes],
                         [("delete", self.first.name)])

    def test_deleting_a_capture_allows_a_new_event_in_the_same_session(self):
        self.plugin.HANDSHAKE_EVENT_DELAY = 0
        with patch.object(self.plugin, '_queue_backend_handshake'), patch.object(self.plugin, '_broadcast_event') as broadcast:
            self.plugin.on_handshake(None, str(self.first), {}, {})
            self.assertEqual(self.signed('handshakes/delete', 'POST',
                json.dumps({'filename': self.first.name}), self.csrf_headers()).status_code, 200)
            self.first.write_bytes(capture())
            self.plugin.on_handshake(None, str(self.first), {}, {})
        new_events = [call for call in broadcast.call_args_list if call.args[0] == 'new_handshake']
        self.assertEqual(len(new_events), 2)
        self.assertEqual(self.plugin._session_handshakes, 2)

    def test_replacing_a_capture_with_same_size_and_mtime_is_detected_by_inode(self):
        initial = self.plugin._list_handshakes()[0]
        stat = self.first.stat()
        replacement = self.captures / 'replacement.tmp'
        replacement.write_bytes(capture(timestamps=(1000000, 2000000)))
        self.assertEqual(replacement.stat().st_size, stat.st_size)
        os.utime(replacement, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        os.replace(replacement, self.first)
        with closing(self.plugin._open_handshake_sync_store()) as connection, connection:
            self.plugin._set_sync_state_value(connection, 'handshake_last_reconcile_at', 0)
        updated = self.plugin._list_handshakes()[0]
        self.assertEqual(updated['id'], initial['id'])
        self.assertEqual(updated['capture']['first_packet_at'], 1)

    def test_forced_sync_journals_in_place_changes_without_inventing_a_recapture(self):
        meta = self.first.with_suffix('.meta.pwnagotchlink.json')
        meta.write_text(json.dumps({'captured_at': 1000, 'session': 7}))
        initial = self.signed('handshakes').json
        inode = self.first.stat().st_ino
        with self.first.open('ab') as output:
            output.write(capture(timestamps=(1700000002000000,)))
        self.assertEqual(self.first.stat().st_ino, inode)
        delta = self.signed('handshakes/changes?cursor=' + str(initial['sync_cursor']))
        self.assertEqual(delta.json['changes'], [])
        self.assertEqual(self.signed('handshakes?force=true').status_code, 200)
        response = self.signed('handshakes/changes?cursor=' + str(initial['sync_cursor']))
        self.assertEqual(response.status_code, 200, response.json)
        self.assertEqual(len(response.json['changes']), 1)
        change = response.json['changes'][0]
        self.assertEqual(change['operation'], 'upsert')
        self.assertEqual(change['filename'], self.first.name)
        updated = change['handshake']
        self.assertEqual(updated['id'], initial['handshakes'][0]['id'])
        self.assertEqual(updated['capture']['packet_count'], 3)
        self.assertEqual(updated['capture']['last_packet_at'], 1700000002)
        self.assertEqual(updated['captured_at'], 1700000002)
        self.assertNotIn('session', updated)
        self.assertEqual(self.plugin._session_handshakes, 0)

    def test_gps_post_uses_indexed_metadata_without_parsing_under_the_writer_lock(self):
        initial = self.plugin._list_handshakes()[0]
        self.plugin._capture_metadata_cache.clear()
        payload = {'filename': self.first.name, 'gps': {'latitude': 45, 'longitude': 5,
            'accuracy': 3, 'timestamp': module.time.time()}}
        with patch.object(self.plugin, '_parse_capture_metadata', side_effect=AssertionError('unexpected packet analysis')) as parse:
            response = self.signed('handshake/add-gps', 'POST', json.dumps(payload), self.csrf_headers())
        self.assertEqual(response.status_code, 200, response.json)
        self.assertEqual(response.json['handshake']['capture'], initial['capture'])
        parse.assert_not_called()

    def test_successful_gps_write_still_acknowledges_when_the_rebuildable_index_is_unavailable(self):
        payload = {'filename': self.first.name, 'gps': {'latitude': 45, 'longitude': 5,
            'accuracy': 3, 'timestamp': module.time.time()}}
        headers = self.csrf_headers()
        with patch.object(module.sqlite3, 'connect', side_effect=sqlite3.OperationalError('index unavailable')):
            response = self.signed('handshake/add-gps', 'POST', json.dumps(payload), headers)
            snapshot = self.signed('handshakes')
        self.assertEqual(response.status_code, 200, response.json)
        self.assertEqual(response.json['handshake']['gps']['latitude'], 45)
        self.assertTrue(Path(self.plugin._link_gps_path(str(self.first))).exists())
        self.assertEqual(snapshot.status_code, 503)

    def test_malformed_or_oversized_optional_sidecar_does_not_hide_the_capture(self):
        meta = self.first.with_suffix('.meta.pwnagotchlink.json')
        for content in ('[]', '{"ssid":[]}', '{"captured_at":1e999}',
                        '{"captured_at":NaN}', '{"ssid":"' + 'x' * (256 * 1024) + '"}'):
            meta.write_text(content)
            item = self.plugin._build_handshake_entry(str(self.first))
            self.assertEqual(item['filename'], self.first.name)
            self.assertEqual(item['ssid'], 'First')
