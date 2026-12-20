"""Validator scripts: a verdict needs a run that executed inputs. Uses stand-in build tools."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

BIN = Path(__file__).resolve().parents[1] / 'bin'


class Verdicts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        (self.tmp / 'repo/src/core').mkdir(parents=True)
        (self.tmp / 'repo/src/core/AdifParser.cpp').write_text('int x;\n')
        # ccache and Ninja work in their own folders here.
        patch = mock.patch.dict(os.environ, {'CCACHE_DIR': str(self.tmp / 'ccache')})
        patch.start()
        self.addCleanup(patch.stop)
        self.tool('qt/bin/moc', 'touch "${@: -1}"')

    def tool(self, name, body):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('#!/usr/bin/env bash\n' + body + '\n')
        path.chmod(0o755)

    def run_script(self, script, target):
        """Run script with a compiler whose output is a program with the given body."""
        (self.tmp / 'target').write_text('#!/usr/bin/env bash\n' + target + '\n')
        self.tool('llvm/bin/clang++', 'while [ $# -gt 0 ] && [ "$1" != -o ]; do shift; done; [ $# -gt 0 ] || { echo x; exit 0; }\n'
                  'cp "%s" "$2"; chmod 755 "$2"' % (self.tmp / 'target'))
        out = self.tmp / 'verdict.json'
        env = {**os.environ, 'VALIDATOR_QT': str(self.tmp / 'qt'), 'VALIDATOR_LLVM': str(self.tmp / 'llvm')}
        env.pop('CXX', None)
        p = subprocess.run(['bash', str(BIN / script), '--repo', str(self.tmp / 'repo'), '--out', str(out)],
                           env=env, capture_output=True, text=True)
        return p.returncode, json.loads(out.read_text())['verdict'] if out.exists() else None

    def test_fuzz(self):
        stats = 'echo "stat::number_of_executed_units: 900"'
        trip = 'echo "x.cpp:1:2: runtime error: signed integer overflow"; exit 77'
        for target, want in ((stats, (0, 'UNCONFIRMED')), (trip, (1, 'CONFIRMED')),
                             ('exit 0', (3, None)), ('exit 127', (3, None)), (stats + '; exit 1', (3, None))):
            self.assertEqual(self.run_script('fuzz-finding.sh', target), want, target)

    def test_corpus(self):
        trip = 'case "$1" in *valid.adi) ;; *) echo "SUMMARY: UndefinedBehaviorSanitizer: x"; exit 99;; esac'
        for target, want in (('exit 0', (0, 'UNCONFIRMED')), (trip, (1, 'CONFIRMED')), ('exit 127', (3, None))):
            self.assertEqual(self.run_script('validate-finding.sh', target), want, target)

    def test_missing_toolchain_gives_no_verdict(self):
        (self.tmp / 'qt/bin/moc').unlink()
        for script in ('fuzz-finding.sh', 'validate-finding.sh'):
            self.assertEqual(self.run_script(script, 'exit 0'), (3, None))


if __name__ == '__main__':
    unittest.main()
