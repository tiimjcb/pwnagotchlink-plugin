from unittest.mock import patch

from configuration_support import ConfigurationTestCase, module


class HeartbeatReliabilityTests(ConfigurationTestCase):
    def run_heartbeat_loop(self, outcomes, durations, token='backend-token'):
        clock = [0.0]
        attempts = []
        plugin = self.plugin
        plugin.live_activity_enabled = True
        plugin.live_activity_session_id = 'existing-session'

        class StopEvent:
            stopped = False

            def wait(self, delay):
                if self.stopped or len(attempts) == len(outcomes):
                    return True
                clock[0] += delay
                return False

            def set(self):
                self.stopped = True

        def send(session_id, backend_token):
            self.assertEqual(session_id, 'existing-session')
            self.assertEqual(backend_token, token)
            index = len(attempts)
            attempts.append(clock[0])
            clock[0] += durations[index]
            outcome = outcomes[index]
            if isinstance(outcome, Exception):
                raise outcome
            if outcome == 'ended':
                plugin._forget_live_activity_state('test confirmed activity end')
            return outcome

        with patch.object(module.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(module.threading, 'Event', return_value=StopEvent()), \
                patch.object(module.threading, 'Thread') as thread, \
                patch.object(plugin, '_get_backend_auth_token', return_value=token), \
                patch.object(plugin, '_send_live_activity_heartbeat', side_effect=send):
            plugin._start_live_activity_heartbeats()
            thread.call_args.kwargs['target']()
        return attempts

    def test_timeouts_and_failures_keep_twenty_second_attempt_cadence(self):
        attempts = self.run_heartbeat_loop([False, False, True], [10, 10, 1])
        self.assertEqual(attempts, [20, 40, 60])
        self.assertTrue(self.plugin.live_activity_enabled)

    def test_unexpected_exception_does_not_kill_the_worker(self):
        attempts = self.run_heartbeat_loop([RuntimeError('network failure'), False, True], [5, 10, 0])
        self.assertEqual(attempts, [20, 40, 60])
        self.assertTrue(self.plugin.live_activity_enabled)

    def test_long_stall_has_no_overlapping_requests_or_catch_up_burst(self):
        attempts = self.run_heartbeat_loop([False, True], [45, 0])
        self.assertEqual(attempts, [20, 85])

    def test_confirmed_end_stops_the_loop(self):
        attempts = self.run_heartbeat_loop(['ended', True], [0, 0])
        self.assertEqual(attempts, [20])
        self.assertFalse(self.plugin.live_activity_enabled)

    def test_start_is_idempotent_while_worker_is_alive(self):
        self.plugin.live_activity_enabled = True
        with patch.object(module.threading, 'Thread') as thread:
            self.plugin._start_live_activity_heartbeats()
            self.plugin._start_live_activity_heartbeats()
            self.assertEqual(thread.call_count, 1)
