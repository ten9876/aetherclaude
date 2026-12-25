"""A PR is reviewed once every check except the macOS ones has passed."""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('dashboard', ROOT / 'bin/tetragon-dashboard.py')
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)


def check(name, status='completed', conclusion='success', id=0):
    return {'id': id, 'name': name, 'status': status, 'conclusion': conclusion}


MAC = check('check-macos', 'queued', None)
CASES = [
    ('passed', [check('build'), check('check-windows')]),
    ('passed', [check('build'), MAC]),
    ('passed', [check('build'), check('check-macos', conclusion='failure'), check('macos-gate', conclusion='failure')]),
    ('passed', [check('build'), check('check-macos', conclusion='cancelled'), check('docs', conclusion='skipped')]),
    ('pending', [check('build', 'in_progress', None), check('check-macos')]),
    ('failed', [check('build', conclusion='failure'), MAC]),
    ('none', [MAC]),
    ('none', []),
]


class ReviewGate(unittest.TestCase):
    def test_both_gates_agree(self):
        script = (ROOT / 'bin/run-agent.sh').read_text()
        rule = re.search(r"ci_status=\$\(echo \"\$ci_runs\" \| jq -r '(.*?)'\)", script, re.S).group(1)
        for expected, runs in CASES:
            with self.subTest(expected=expected, runs=runs):
                out = subprocess.run(['jq', '-r', rule], input=json.dumps({'check_runs': runs}),
                                     capture_output=True, text=True, check=True).stdout.strip()
                self.assertEqual(out, expected)
                self.assertEqual(td._checks_ready(runs), expected == 'passed')

    def test_candidate(self):
        def payload(action='completed', **job):
            return {'action': action, 'workflow_job': {
                'id': 1, 'name': 'build', 'conclusion': 'success', 'head_sha': 'abc', **job}}
        self.assertTrue(td._review_candidate(payload()))
        for other in (payload('queued'), payload(conclusion='failure'), payload(name='check-macos'),
                      payload(name='macos-gate'), {}):
            self.assertIsNone(td._review_candidate(other))

    def start(self, runs, prs, alive=()):
        started = []
        alive = iter(alive)

        def get(path):
            return {'check_runs': runs} if path.startswith('commits/') else prs
        with tempfile.TemporaryDirectory() as state, patch.object(td, 'AC_STATE', state), \
                patch.object(td, 'append_event'), patch.object(td, '_ci_head_pr_cache', {}), \
                patch.object(td, '_orchestrator_alive', lambda key: next(alive, False)):
            for _ in range(2):   # a second job for the same head starts nothing more
                td._start_ready_review({'id': 1, 'head_sha': 'abc'}, get, started.append, lambda s: None)
            if started:
                self.assertEqual(Path(state, 'trigger-event.pr-7').read_text(), 'workflow_job:completed')
        td._review_ready_heads.clear()
        return started

    def test_start(self):
        prs = [{'number': 7, 'head': {'sha': 'abc'}}]
        lagging = check('build', 'in_progress', None, id=1)
        self.assertEqual(self.start([lagging, MAC], prs), ['pr-7'])
        self.assertEqual(self.start([lagging, MAC], prs, alive=[True, True]), ['pr-7'])
        self.assertEqual(self.start([lagging, check('check-windows', 'queued', None)], prs), [])
        self.assertEqual(self.start([lagging, MAC], []), [])


if __name__ == '__main__':
    unittest.main()
