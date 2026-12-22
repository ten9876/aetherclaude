"""Exercise the deployed symlinks and the host-specific Claude paths offline."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / 'bin'
sys.path.insert(0, str(BIN))
from ac_host import HOST, load_host


class HostPortabilityTests(unittest.TestCase):
    def test_shell_and_python_agree_through_deployed_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / 'ac-host.sh'
            link.symlink_to(BIN / link.name)
            result = subprocess.check_output([
                'bash', '-ec', 'source "$1"; shift; for key; do echo "$key=${!key}"; done',
                'bash', str(link), *HOST
            ], text=True)
            for key, value in HOST.items():
                self.assertIn(f'{key}={value}', result.splitlines())

    def test_agent_instructions_name_paths_of_this_host(self):
        texts = [*(ROOT / 'skills').rglob('*.md'), *(ROOT / 'config/claude/agents').glob('*.md')]
        self.assertGreater(len(texts), 5)
        for path in texts:
            self.assertNotIn('/Users/', path.read_text(), path.name)

    def test_settings_deny_rules_follow_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = Path(tmp) / 'settings.json'
            settings.write_text('{"permissions":{"allow":["Read"]},"model":"keep"}')
            for platform in ('darwin', 'linux'):
                home = load_host(platform)['AC_HOME']
                subprocess.run([
                    sys.executable, '-c',
                    "import sys, runpy, ac_host; ac_host.HOST = ac_host.load_host(sys.argv.pop(1)); "
                    "runpy.run_path('sync-claude-settings.py', run_name='__main__')",
                    platform, '--settings', str(settings),
                    '--deny-list', str(ROOT / 'config/claude/deny-tools.json')
                ], cwd=BIN, check=True)
                saved = json.loads(settings.read_text())
                rules = saved['permissions']['deny']
                self.assertIn(f'Read(/{home}/.env)', rules)
                self.assertIn(f'Edit(/{home}/.claude/settings.json)', rules)
                self.assertIn(f'Bash(cat {home}/.github-app-key.pem)', rules)
                self.assertEqual(saved['permissions']['allow'], ['Read'])
                self.assertEqual(saved['model'], 'keep')

    def test_stat_and_token_scrub(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'session log.jsonl'
            log.write_text('ghs_' + 'x' * 36 + '\n')
            os.utime(log, (1700000000, 1700000000))
            script = (BIN / 'run-agent.sh').read_text()
            sweep = script.split('# Scrub tokens from Claude Code session logs', 1)[1]
            scrub = sweep[sweep.index('    sed '):sweep.index('\ndone')]
            subprocess.run(['bash', '-ec', '''
                source ./ac-host.sh
                f=$1
                test "$(stat "${STAT_MTIME[@]}" "$f")" = 1700000000
                test "$(stat "${STAT_SIZE[@]}" "$f")" = 41
            ''' + scrub, 'bash', str(log)], cwd=BIN, check=True)
            self.assertEqual(log.read_text(), 'ghs_***\n')


if __name__ == '__main__':
    unittest.main()
