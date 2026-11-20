"""Offline legacy session cleanup smoke test with an isolated real tmux server."""
import shutil
import subprocess
import unittest

from test_workflow import OfflineTestCase, SCRIPT


class TmuxSmokeTest(OfflineTestCase):
    def test_legacy_session_cleanup_with_real_tmux(self):
        tmux = shutil.which('tmux')
        self.assertIsNotNone(tmux, 'Install tmux to run the session cleanup smoke test')

        socket = str(self.root / 'tmux.sock')
        tmux_args = [tmux, '-S', socket, '-f', '/dev/null']
        env = dict(self.env, TEST_TMUX=tmux, TEST_TMUX_SOCKET=socket)
        env.pop('TMUX', None)
        env.pop('TMUX_PANE', None)
        self.addCleanup(subprocess.run, [*tmux_args, 'kill-server'],
                        env=env, capture_output=True, timeout=10)

        config, run = self.legacy_config('SMB = On\nHTTP = On\n')
        for name in ('smb_relay_attack', 'unrelated'):
            subprocess.run([*tmux_args, 'new-session', '-d', '-s', name, '/bin/sh'],
                           env=env, check=True, capture_output=True, timeout=10)

        self.mock('tmux', 'exec "$TEST_TMUX" -S "$TEST_TMUX_SOCKET" -f /dev/null "$@"\n')
        command = [
            'bash', '-c',
            'source "$1"; RESPONDER_CONFIG_FILE="$2"; '
            'validate_privileges() { :; }; shift 2; main "$@"',
            'test', str(SCRIPT), str(config),
        ]
        restore = ['-r', str(run / 'Responder.conf.backup')]
        blocked = subprocess.run(command + restore, env=env, capture_output=True,
                                 text=True, timeout=10)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn('Stop the existing session', blocked.stderr)
        self.assertEqual(config.read_text(), 'SMB = Off\nHTTP = Off\n')

        for args in (['-k'], restore):
            result = subprocess.run(command + args, env=env, capture_output=True,
                                    text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)

        remaining = subprocess.run([*tmux_args, 'list-sessions', '-F', '#{session_name}'],
                                   env=env, check=True, capture_output=True, text=True, timeout=10)
        self.assertEqual(remaining.stdout.splitlines(), ['unrelated'])
        self.assertEqual(config.read_text(), 'SMB = On\nHTTP = On\n')
        self.assertFalse(config.with_name('Responder.conf.ntlmninja.lock').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
