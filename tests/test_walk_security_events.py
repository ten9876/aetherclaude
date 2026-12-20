"""CodeGuard and DefenseClaw events reach the Agent Walk.

Run: python3 tests/test_walk_security_events.py
PR scans write one line to validation.log that the dashboard turns into a
stage-4 event of the run's trace, without counting as a gate scan or block.
A followed log that first appears after the dashboard started is read from
its first line.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('tetragon_dashboard', ROOT / 'bin' / 'tetragon-dashboard.py')
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)


def shell_function(name):
    script = (ROOT / 'bin/run-agent.sh').read_text()
    start = script.index(f'{name}() {{')
    return script[start:script.index('\n}\n', start) + 3]


class Follow(unittest.TestCase):
    def test_a_file_that_appears_later_is_read_from_the_start(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, 'validation.log')
            threading.Timer(0.3, lambda: path.write_text('first\n')).start()
            f, _ = td._open_follow(str(path), poll=0.05)
            self.assertEqual(f.readline(), 'first\n')
            f.close()

    def test_an_existing_file_is_followed_from_its_end(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, 'validation.log')
            path.write_text('old\n')
            f, _ = td._open_follow(str(path))
            self.assertEqual(f.readline(), '')
            f.close()


class PrScans(unittest.TestCase):
    def test_a_pr_scan_becomes_a_walk_event_of_its_trace(self):
        with tempfile.TemporaryDirectory() as d:
            env = {**os.environ, 'AC_LOGS': d, 'AETHER_TRACE_ID': '1aadf870-fca2-11f1-9899-95ca1f703128'}
            subprocess.run(['bash', '-c', shell_function('codeguard_walk') + 'codeguard_walk 7957 "2 finding(s) on changed lines"'],
                           env=env, check=True)
            log = Path(d, 'validation.log')
            line = log.read_text()
            self.assertRegex(line, r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \[1aadf870\] VALIDATE: CodeGuard PR #7957: 2 finding\(s\)')
            for counted in ('Running CodeGuard', 'BLOCKED', 'VALIDATE: Validating', 'VALIDATE: PASSED', 'VALIDATE: FAILED'):
                self.assertNotIn(counted, line)
            events = []
            with mock.patch.object(td, 'append_event', events.append), \
                    mock.patch.object(td, '_open_follow', lambda path: (open(path), 0)), \
                    mock.patch.object(td, '_tail_rotation_check', side_effect=StopIteration):
                with self.assertRaises(StopIteration):
                    td.tail_validation_log(str(log))
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual((e['source'], e['policy'], e['type']), ('codeguard', 'codeguard', 'GUARD'))
        self.assertTrue(e['trace_id'].startswith('1aadf870'))
        self.assertEqual(td._classify_agent_walk_stage(e['type'], e['source'], e['args'], e['binary']), 4)

    def test_every_outcome_of_the_pr_scan_is_logged(self):
        script = (ROOT / 'bin/run-agent.sh').read_text()
        scan = script[script.index('local codeguard_block="" cg_count=0'):script.index('render_skill_full prepends')]
        self.assertEqual(len(re.findall(r'^ +codeguard_walk ', scan, re.M)), 3)


if __name__ == '__main__':
    unittest.main()
