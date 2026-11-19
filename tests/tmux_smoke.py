"""Offline rollback smoke test with an isolated real tmux server."""
from pathlib import Path
import shutil
import subprocess
import unittest

from test_workflow import OfflineTestCase, SCRIPT


class TmuxSmokeTest(OfflineTestCase):
    def test_failed_setup_rolls_back_with_real_tmux(self):
        tmux = shutil.which('tmux')
        self.assertIsNotNone(tmux, 'Install tmux to run the rollback smoke test')

        socket = str(self.root / 'tmux.sock')
        tmux_args = [tmux, '-S', socket, '-f', '/dev/null']
        env = dict(self.env, TEST_TMUX=tmux, TEST_TMUX_SOCKET=socket)
        env.pop('TMUX', None)
        env.pop('TMUX_PANE', None)
        self.addCleanup(subprocess.run, [*tmux_args, 'kill-server'],
                        env=env, capture_output=True, timeout=10)

        config = self.root / 'Responder.conf'
        original = 'SMB = On\nHTTP = On\n'
        config.write_text(original)
        observed_config = self.root / 'config-at-failure'
        env.update(TEST_CONFIG=str(config), TEST_OBSERVED_CONFIG=str(observed_config))
        self.mock('ip', 'exit 0\n')
        self.mock('sleep', 'exit 0\n')
        self.mock('tmux', """if [ "$1" = split-window ]; then
    "$TEST_TMUX" -S "$TEST_TMUX_SOCKET" has-session -t '=smb_relay_attack' || exit 98
    cp "$TEST_CONFIG" "$TEST_OBSERVED_CONFIG" || exit 98
    echo 'Injected split-window failure' >&2
    exit 1
fi
exec "$TEST_TMUX" -S "$TEST_TMUX_SOCKET" -f /dev/null "$@"
""")

        result = subprocess.run([
            'bash', '-c',
            'source "$1"; RESPONDER_CONFIG_FILE="$2"; '
            'validate_privileges() { :; }; shift 2; main "$@"',
            'test', str(SCRIPT), str(config), '-R', '-i', 'eth0',
            '-f', str(self.targets), '-o', str(self.reports),
        ], env=env, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Injected split-window failure', result.stderr)
        self.assertEqual(observed_config.read_text(), 'SMB = Off\nHTTP = Off\n')
        self.assertEqual(config.read_text(), original)

        remaining = subprocess.run([*tmux_args, 'has-session', '-t', '=smb_relay_attack'],
                                   env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(remaining.returncode, 1, remaining.stdout + remaining.stderr)
        self.assertFalse(Path(f'{config}.ntlmninja.lock').exists())
        status = next(self.reports.glob('*/status'))
        self.assertIn('status=failed', status.read_text())


if __name__ == '__main__':
    unittest.main(verbosity=2)
