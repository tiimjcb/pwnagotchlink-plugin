import json
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError
from unittest.mock import patch

from flask import request
from configuration_support import ConfigurationTestCase, module


class BackendLoggingTests(ConfigurationTestCase):
    def test_http_errors_keep_status_and_code_without_logging_bodies(self):
        for method in ('GET', 'POST'):
            for body in ({'error': 'invalid_token', 'message': 'secret-token\nforged log'},
                         ['secret-token'], 'secret-token', None):
                with self.subTest(method=method, body=body):
                    raw = json.dumps(body).encode()
                    stream = BytesIO(raw)
                    failure = HTTPError('https://fixture.invalid', 401, 'fixture', {}, stream)
                    with patch.object(module, 'urlopen', side_effect=failure), \
                            self.assertLogs(level='WARNING') as logs:
                        if method == 'GET':
                            data, error = self.plugin._backend_get_json('/hello')
                        else:
                            data, error = self.plugin._backend_post_json('/handshake', {})
                    self.assertIsNone(data)
                    self.assertEqual(error['status'], 401)
                    self.assertNotIn('secret-token', '\n'.join(logs.output))
                    self.assertNotIn('forged log', '\n'.join(logs.output))
                    self.assertTrue(stream.closed)

    def test_success_response_must_be_a_bounded_json_object(self):
        self.plugin.BACKEND_RESPONSE_MAX_BYTES = 16
        for method in ('GET', 'POST'):
            for raw in (b'[]', b'null', b'not-json', b'{"value":"' + b'x' * 40 + b'"}'):
                with self.subTest(method=method, raw=raw):
                    with patch.object(module, 'urlopen', return_value=BytesIO(raw)), \
                            self.assertLogs(level='ERROR'):
                        if method == 'GET':
                            data, error = self.plugin._backend_get_json('/hello')
                        else:
                            data, error = self.plugin._backend_post_json('/handshake', {})
                    self.assertIsNone(data)
                    self.assertEqual(error['status'], 502)

    def test_broken_http_error_body_preserves_status(self):
        for method in ('GET', 'POST'):
            failure = HTTPError('https://fixture.invalid', 503, 'fixture', {}, BytesIO())
            with patch.object(failure, 'read', side_effect=RuntimeError('truncated')), \
                    patch.object(module, 'urlopen', side_effect=failure), \
                    self.assertLogs(level='WARNING'):
                if method == 'GET':
                    _, error = self.plugin._backend_get_json('/hello')
                else:
                    _, error = self.plugin._backend_post_json('/handshake', {})
            self.assertEqual(error['status'], 503)

    def test_error_codes_cannot_inject_log_lines(self):
        for value in ('invalid_token\nforged', {'secret': 'x'}, 'x' * 100):
            self.assertEqual(self.plugin._backend_error_code({'error': value}), 'unknown_error')


class LogStreamTests(ConfigurationTestCase):
    def setUp(self):
        super().setUp()
        self.log = Path(self.directory.name) / 'pwnagotchi.log'
        self.log.write_bytes(b'old\ninitial\n')
        self.plugin._get_log_file_path = lambda: str(self.log)

    def open_state(self):
        state = self.plugin._open_log_follow_state(str(self.log))
        self.addCleanup(self.plugin._close_log_follow_state, state)
        return state

    def append(self, raw):
        with self.log.open('ab') as handle:
            handle.write(raw)

    def texts(self, lines):
        return [line['text'] for line in lines]

    def test_snapshot_and_follow_have_no_gap(self):
        state = self.open_state()
        # Append while the snapshot is being prepared, after its boundary was set.
        self.append(b'between\n')
        snapshot = self.plugin._read_log_tail_snapshot(str(self.log), 1, state)
        self.assertEqual(self.texts(snapshot), ['initial'])
        self.assertEqual(self.texts(self.plugin._read_log_follow_lines(state)), ['between'])

    def test_partial_utf8_lines_are_emitted_only_once_complete(self):
        state = self.open_state()
        self.plugin._read_log_tail_snapshot(str(self.log), 10, state)
        self.append(b'caf\xc3')
        self.assertEqual(self.plugin._read_log_follow_lines(state), [])
        self.append(b'\xa9\n')
        self.assertEqual(self.texts(self.plugin._read_log_follow_lines(state)), ['caf\u00e9'])

    def test_unfinished_snapshot_line_joins_followed_bytes(self):
        self.log.write_bytes(b'complete\npart')
        state = self.open_state()
        self.assertEqual(self.texts(self.plugin._read_log_tail_snapshot(str(self.log), 10, state)), ['complete'])
        self.append(b'ial\n')
        self.assertEqual(self.texts(self.plugin._read_log_follow_lines(state)), ['partial'])

    def test_snapshot_is_bounded_and_skips_first_fragment(self):
        self.plugin.LOG_SNAPSHOT_MAX_BYTES = 10
        self.log.write_bytes(b'x' * 100 + b'\nlast\n')
        self.assertEqual(self.texts(self.plugin._read_log_tail_snapshot(str(self.log), 10)), ['last'])

    def test_long_lines_and_read_work_are_bounded(self):
        self.plugin.LOG_LINE_MAX_BYTES = 8
        self.plugin.LOG_READ_MAX_BYTES = 10
        state = self.open_state()
        self.plugin._read_log_tail_snapshot(str(self.log), 10, state)
        self.append(b'x' * 25)
        for _ in range(3):
            self.assertEqual(self.plugin._read_log_follow_lines(state), [])
            self.assertLessEqual(len(state['partial']), 8)
        self.append(b'\nok\n')
        self.assertEqual(self.texts(self.plugin._read_log_follow_lines(state)), ['xxxxxxxx [truncated]', 'ok'])

    def test_rotation_and_truncation_start_at_beginning(self):
        for rotate in (False, True):
            with self.subTest(rotate=rotate):
                self.log.write_bytes(b'previous-content\n')
                state = self.open_state()
                if rotate:
                    self.log.rename(self.log.with_suffix('.old'))
                self.log.write_bytes(b'new\n')
                new_state = self.plugin._refresh_log_follow_state(str(self.log), state)
                self.addCleanup(self.plugin._close_log_follow_state, new_state)
                self.assertTrue(state['handle'].closed)
                self.assertEqual(self.texts(self.plugin._read_log_follow_lines(new_state)), ['new'])

    def test_sse_marks_overflow_and_keeps_recent_real_lines(self):
        self.plugin.LOG_STREAM_MAX_PENDING_LINES = 2
        with self.app.test_request_context('/logs'):
            response = self.plugin._logs_stream_response(request)
            stream = iter(response.response)
            self.assertIn('event: snapshot', next(stream))
            self.append(b'one\ntwo\nthree\nfour\n')
            self.assertIn('skipped 2 lines', next(stream))
            self.assertIn('three', next(stream))
            response.close()

    def test_unload_closes_log_stream_handle(self):
        with self.app.test_request_context('/logs'):
            with patch.object(self.plugin, '_close_log_follow_state', wraps=self.plugin._close_log_follow_state) as close:
                response = self.plugin._logs_stream_response(request)
                stream = iter(response.response)
                next(stream)
                self.plugin._handshake_shutdown.set()
                with self.assertRaises(StopIteration):
                    next(stream)
                self.assertTrue(close.call_args.args[0]['handle'].closed)
                response.close()

    def test_late_created_file_is_read_from_start(self):
        self.log.unlink()
        self.assertIsNone(self.plugin._open_log_follow_state(str(self.log)))
        self.log.write_bytes(b'first\n')
        state = self.plugin._refresh_log_follow_state(str(self.log), None)
        self.addCleanup(self.plugin._close_log_follow_state, state)
        self.assertEqual(self.texts(self.plugin._read_log_follow_lines(state)), ['first'])

    def test_log_download_is_bounded_and_removed_when_response_closes(self):
        self.plugin.LOG_DOWNLOAD_MAX_BYTES = 16
        self.log.write_bytes(b'old line' * 10 + b'\nrecent\n')
        created = []
        original = module.tempfile.mkstemp

        def temporary(*args, **kwargs):
            kwargs['dir'] = self.directory.name
            fd, path = original(*args, **kwargs)
            created.append(Path(path))
            return fd, path

        with patch.object(module.tempfile, 'mkstemp', side_effect=temporary):
            response = self.signed('logs/download')
            self.assertEqual(response.status_code, 200)
            self.assertLessEqual(len(response.data), 16)
            self.assertIn(b'recent', response.data)
            response.close()
        self.assertTrue(created)
        self.assertTrue(all(not path.exists() for path in created))
