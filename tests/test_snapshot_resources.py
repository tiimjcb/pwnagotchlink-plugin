from contextlib import closing
import json
import os
from pathlib import Path
import struct
import sys
import threading
import unittest
from unittest.mock import patch

from flask import request
from configuration_support import ConfigurationTestCase
from test_capture_metadata import capture


class SnapshotResourceTests(ConfigurationTestCase):
    def setUp(self):
        super().setUp()
        self.folder = self.path.parent / "captures"
        self.folder.mkdir()
        self.plugin._get_handshakes_dir = lambda: str(self.folder)
        self.addCleanup(self.plugin.on_unload, None)

    def test_large_snapshot_only_decodes_requested_pages_and_survives_deletion(self):
        self.plugin._synchronize_handshake_index()
        with closing(self.plugin._open_handshake_sync_store()) as db, db:
            db.executemany("INSERT INTO handshake_index(filename,payload_json,revision) VALUES(?,?,1)",
                           ((str(i), json.dumps(dict(filename=str(i), captured_at=i, session=42)))
                            for i in range(56000)))
        with patch.object(self.plugin, "_capture_paths", side_effect=AssertionError("rescan")):
            first = self.signed("handshakes?limit=25&adaptive=true").json
            token = first["snapshot_token"]
            self.assertEqual(first["total"], 56000)
            self.assertEqual(len(first["handshakes"]), 750)
            self.assertEqual(first["handshakes"][0], dict(filename="55999", captured_at=55999))
            snapshot = self.plugin._handshake_snapshots[token][1]
            self.assertEqual(snapshot.offsets.buffer_info()[1], 56001)
            self.assertEqual(snapshot.offsets.itemsize, 8)
            with closing(self.plugin._open_handshake_sync_store()) as db, db:
                db.execute("DELETE FROM handshake_index")
            last = self.signed("handshakes?limit=750&offset=55500&snapshot_token=" + token).json
            self.assertEqual(len(last["handshakes"]), 500)
            self.assertEqual(last["handshakes"][-1]["filename"], "0")
            self.assertFalse(last["has_more"])

    def test_close_unstarted_stream_releases_slot_once(self):
        for limit, create in [(4, self.plugin._stream_response),
                              (2, lambda: self.plugin._logs_stream_response(request))]:
            with self.app.test_request_context(method="HEAD"):
                responses = [create() for _ in range(limit)]
                self.assertEqual(create()[1], 429)
                responses[-1].close()
                responses[-1].close()
                replacement = create()
                self.assertEqual(replacement.status_code, 200)
                self.assertEqual(create()[1], 429)
                replacement.close()
                for response in reversed(responses[:-1]):
                    response.close()

    def test_native_notifications_are_targeted_and_idempotent(self):
        path = self.folder / "Example_aabbccddeeff.pcapng"
        path.write_bytes(capture())
        self.plugin._synchronize_handshake_index()
        native = path.with_suffix(".gps.json")
        native.write_text('{"Latitude":43,"Longitude":4}')
        def event(mask, name):
            raw = os.fsencode(name) + b"\0"
            return struct.pack("=iIII", 1, mask, 0, len(raw)) + raw

        with patch.object(self.plugin, "_broadcast_event") as notify, \
                patch.object(self.plugin, "_capture_paths", side_effect=AssertionError("rescan")):
            self.plugin._gps_notifications(str(self.folder), event(8, "foo.gps.pwnagotchlink.json"))
            notify.assert_not_called()
            self.plugin._gps_notifications(str(self.folder), event(128, native.name))
            self.plugin._gps_notifications(str(self.folder), event(8, native.name))
            self.assertEqual(notify.call_count, 1)
            self.assertEqual(notify.call_args.args[0], "handshake_gps_updated")
            self.assertEqual(self.plugin._list_handshakes()[0]["gps"]["latitude"], 43)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux inotify")
    def test_linux_watch_detects_atomic_rename(self):
        path = self.folder / "Example_aabbccddeeff.pcapng"
        path.write_bytes(capture())
        self.plugin._synchronize_handshake_index()
        ready = threading.Event()
        with patch.object(self.plugin, "_broadcast_event", side_effect=lambda *_: ready.set()):
            self.plugin._start_gps_watch()
            self.assertIsNotNone(self.plugin._gps_watch_stop)
            tmp = self.folder / "pending"
            tmp.write_text('{"Latitude":43,"Longitude":4}')
            tmp.replace(path.with_suffix(".gps.json"))
            self.assertTrue(ready.wait(3))
