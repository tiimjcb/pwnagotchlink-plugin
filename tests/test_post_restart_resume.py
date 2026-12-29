from unittest.mock import Mock, patch
from flask import request
from configuration_support import ConfigurationTestCase, module


class PostRestartResumeTests(ConfigurationTestCase):
    def test_new_api_resume_waits_for_periodic_heartbeat_to_preserve_post_restart(self):
        self.plugin._write_backend_registration_state('backend-token')
        with patch.object(self.plugin, '_backend_post_json', return_value=({'ok': True, 'live_activity': True,
                'live_activity_session_id': 'original-ios-session', 'resume_handled': True}, None)) as backend, \
                patch.object(self.plugin, '_send_live_activity_heartbeat') as heartbeat, \
                patch.object(self.plugin, '_start_live_activity_heartbeats') as start:
            self.plugin._resume_live_activity_after_boot('test')
            self.assertEqual(backend.call_args.args[0], '/live-activity/resume')
            self.assertEqual(backend.call_args.args[1]['plugin_session_id'], str(self.plugin._session_id))
            heartbeat.assert_not_called()
            start.assert_called_once()
            self.assertTrue(self.plugin.live_activity_enabled)
            self.assertEqual(self.plugin.live_activity_session_id, 'original-ios-session')

    def test_legacy_hello_fallback_still_sends_its_initial_heartbeat(self):
        self.plugin._write_backend_registration_state('backend-token')
        with patch.object(self.plugin, '_backend_post_json', return_value=(None, {'status': 404})), \
                patch.object(self.plugin, '_backend_get_json', return_value=({'ok': True, 'live_activity': True,
                    'live_activity_session_id': 'legacy-ios-session'}, None)), \
                patch.object(self.plugin, '_send_live_activity_heartbeat', return_value=True) as heartbeat, \
                patch.object(self.plugin, '_start_live_activity_heartbeats') as start:
            self.plugin._resume_live_activity_after_boot('test')
            heartbeat.assert_called_once_with('legacy-ios-session', 'backend-token')
            start.assert_called_once()

    def test_late_resume_response_does_not_restore_state_after_unload_or_token_change(self):
        for change in ('unload', 'token', 'local_mode'):
            with self.subTest(change=change):
                self.plugin._live_activity_boot_resume_stop_event.clear()
                self.plugin.options = {'local_mode': False}
                self.plugin._write_backend_registration_state('backend-token')

                def respond(*args, **kwargs):
                    if change == 'unload':
                        self.plugin.on_unload(None)
                    elif change == 'token':
                        self.plugin._write_backend_registration_state('replacement-token')
                    else:
                        self.plugin.options['local_mode'] = True
                    return {'ok': True, 'live_activity': True,
                            'live_activity_session_id': 'stale-session', 'resume_handled': True}, None

                with patch.object(self.plugin, '_backend_post_json', side_effect=respond), \
                        patch.object(self.plugin, '_start_live_activity_heartbeats') as start, \
                        patch.object(self.plugin, '_mark_backend_hello_success') as mark:
                    self.plugin._resume_live_activity_after_boot('test')
                    start.assert_not_called()
                    mark.assert_not_called()
                    self.assertFalse(self.plugin.live_activity_enabled)

    def test_inactive_resume_does_not_start_heartbeat(self):
        self.plugin._write_backend_registration_state('backend-token')
        with patch.object(self.plugin, '_backend_post_json', return_value=({'ok': True, 'live_activity': False}, None)), \
                patch.object(self.plugin, '_start_live_activity_heartbeats') as start:
            self.plugin._resume_live_activity_after_boot('test')
            start.assert_not_called()

    def test_restart_worker_has_no_backend_request_or_extra_wait(self):
        with patch.object(module.threading, 'Thread') as thread, \
                patch.object(module.time, 'sleep') as sleep, \
                patch.object(module.pwnagotchi, 'restart', Mock(), create=True) as restart, \
                patch.object(self.plugin, '_backend_post_json') as backend:
            self.plugin._schedule_restart_in_mode('AUTO')
            thread.call_args.kwargs['target']()
            restart.assert_called_once_with('AUTO')
            sleep.assert_called_once_with(self.plugin.RESTART_DELAY)
            backend.assert_not_called()

    def test_app_restart_forgets_local_state_without_announcing_a_restart(self):
        self.plugin.live_activity_enabled = True
        self.plugin.live_activity_session_id = 'existing-ios-session'
        with patch.object(self.plugin, '_schedule_restart_in_mode') as restart, \
                patch.object(self.plugin, '_backend_post_json') as backend:
            with self.app.test_request_context(json={'mode': 'auto'}, method='POST'):
                self.plugin._handle_restart(request)
            restart.assert_called_once_with('AUTO')
            backend.assert_not_called()
            self.assertFalse(self.plugin.live_activity_enabled)
