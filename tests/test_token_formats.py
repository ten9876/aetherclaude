"""Every place that removes or blocks credentials handles the current token formats."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

BIN = Path(__file__).resolve().parents[1] / 'bin'
JWT = 'eyJ' + 'a1B2' * 9 + '.' + 'c3D4_-' * 40 + '.' + 'e5F6-_' * 14
TOKENS = {'app': 'ghs_1234567_' + JWT, 'old app': 'ghs_' + 'x1' * 18, 'personal': 'ghp_' + 'x1' * 18,
          'fine-grained': 'github_pat_' + 'x1' * 11 + '_' + 'y2' * 30,
          'claude': 'sk-ant-oat01-' + 'a1' * 12 + '_' + 'b2' * 14 + '-_' + 'c3' * 12}


class TokenFormats(unittest.TestCase):
    def test_session_scrubbers(self):
        for script, marker in (('run-agent.sh', '# Scrub tokens from Claude Code session logs'),
                               ('batch-triage.sh', '# End-of-run scrubber')):
            text = (BIN / script).read_text()
            block = text[text.index(marker):]
            block = block[:block.index('\ndone') + 5]
            with tempfile.TemporaryDirectory() as home:
                folder = Path(home) / '.claude/projects/p/subagents'
                folder.mkdir(parents=True)
                for name in ('a.jsonl', ' two words .jsonl', 'back\\slash.jsonl'):
                    (folder / name).write_text(''.join(json.dumps({'t': f'A="{t}" x:{t}@h'}) + '\n' for t in TOKENS.values()))
                subprocess.run(['bash', '-c', 'log() { :; }; source "$1/ac-host.sh"; HOME=$2; unset WEBHOOK_SECRET; eval "$3"',
                                '_', str(BIN), home, block])
                for path in folder.iterdir():
                    for kind, line in zip(TOKENS, path.read_text().splitlines()):
                        self.assertRegex(json.loads(line)['t'], r'^A="[a-z_-]+\*\*\*" x:[a-z_-]+\*\*\*@h$', (script, path.name, kind))

    def test_diff_gate(self):
        text = (BIN / 'validate-diff.sh').read_text()
        patterns = re.findall(r"^    '(.+)'$", text[text.index('CREDENTIAL_PATTERNS=('):].split('\n)', 1)[0], re.M)
        for kind, token in TOKENS.items():
            self.assertTrue(any(re.search(p, token) for p in patterns), kind)

    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_comment_gate(self):
        line = next(x for x in (BIN / 'github-mcp-server.js').read_text().splitlines() if x.startswith('const CRED_RE'))
        out = subprocess.run(['node', '-e', line + '''
            console.log(JSON.stringify(JSON.parse(process.argv[1]).map(t => CRED_RE.some(p => p.test(t)))))''',
            json.dumps([*TOKENS.values(), 'highs_and_lows_' * 5, 'ghs_*** sk-ant-***'])], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(out.stdout), [True] * len(TOKENS) + [False, False])

    def test_event_redaction(self):
        for script in ('eslogger-bridge.py', 'tetragon-dashboard.py'):
            text = (BIN / script).read_text()
            for prefix in ('ghs_', 'ghp_', 'sk-ant-'):
                found = re.findall(r"r'\(?(" + prefix + r"\[[^']+?\}?)\)?'", text)
                self.assertTrue(found, (script, prefix))
                for pattern in found:
                    if pattern.endswith('}'):
                        for token in TOKENS.values():
                            if token.startswith(prefix):
                                self.assertEqual(re.sub(pattern, '', token), '', (script, pattern))


if __name__ == '__main__':
    unittest.main()
