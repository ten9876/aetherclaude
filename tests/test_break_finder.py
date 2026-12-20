"""Tests for bin/break_finder.py: naming the PR behind a red run that covers several commits.

Run: python3 tests/test_break_finder.py
Git is real; the sandboxed builds and GitHub are faked. The invariant under
test: a PR is named only when all the new failures are absent at the commit
before its own and present at its own.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

TMP = tempfile.TemporaryDirectory()
os.environ['CONTRIBUTOR_DB'] = str(Path(TMP.name, 'contributors.db'))
BIN = Path(__file__).resolve().parents[1] / 'bin'
sys.path.insert(0, str(BIN))
spec = importlib.util.spec_from_file_location('break_finder', BIN / 'break_finder.py')
finder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(finder)
check, points = finder.build_check, finder.points

FAILURES = ['test:a_test', 'test:b_test']


def built(failed=(), known=(), **other):
    return {'state': 'failed' if failed else 'passed', 'stage': 'tests', 'tests': 9, 'flaky': [], 'errors': [], 'more_failed': 0,
            'failed': [{'test': t} for t in failed], 'known': list(known), **other}


class Outcome(unittest.TestCase):
    def test_tests(self):
        for result, want in (
                (built(), 'pass'), (built(['a_test', 'b_test']), 'fail'),
                (built(known=['a_test', 'b_test', 'old']), 'fail'),   # main has the failures by now
                (built(['a_test'], ['b_test']), 'fail'), (built(['other']), 'pass'),
                (built(['a_test']), None), (built(flaky=['a_test']), None), (built(['other'], more_failed=3), None),
                ({**built(), 'state': 'failed', 'stage': 'build'}, None)):
            self.assertEqual(finder.outcome(result, FAILURES), want, result)

    def test_compile_errors(self):
        broken = {**built(), 'state': 'failed', 'stage': 'build', 'errors': ['src/a.cpp:3:1: error: no member']}
        self.assertEqual(finder.outcome(broken, ['compile:src/a.cpp']), 'fail')
        self.assertIsNone(finder.outcome(broken, ['compile:src/b.cpp']))
        self.assertEqual(finder.outcome(built(), ['compile:src/a.cpp']), 'pass')

    def test_what_cannot_be_compared(self):
        for failures in ([], ['compile:'], ['sanitizer:x'], ['test:a_test', 'compile:src/a.cpp']):
            self.assertIsNone(finder.outcome(built(), failures))
        with self.assertRaises(finder.NoResult):
            finder.outcome({'state': 'error', 'errors': ['no slot']}, FAILURES)


class Search(unittest.TestCase):
    def test_every_position(self):
        for length in range(2, 20):
            for culprit in range(1, length):
                asked = []
                found = finder.first_bad(range(length), lambda i: asked.append(i) or ('fail' if i >= culprit else 'pass'))
                self.assertEqual(found, (culprit, None))
                self.assertTrue({culprit - 1, culprit} <= set(asked))   # both sides were built
                self.assertEqual(len(asked), len(set(asked)))           # nothing twice

    def test_unproven(self):
        for verdicts in (['pass', 'pass', 'pass'], ['fail', 'fail', 'fail'], ['pass', None, 'fail'], [None, 'fail', 'fail'],
                         ['pass', 'pass', None], ['fail', 'fail', 'fail', 'fail', 'fail', 'fail', 'fail']):
            found, reason = finder.first_bad(range(len(verdicts)), verdicts.__getitem__)
            self.assertIsNone(found, verdicts)
            self.assertTrue(reason)

    def test_two_builds_run_side_by_side_and_one_lane_stays_free(self):
        pair = threading.Barrier(2, timeout=20)

        def test(i):
            if i in (3, 1):
                pair.wait()   # returns only once both builds are running
            return 'fail' if i >= 2 else 'pass'
        self.assertEqual(finder.first_bad(range(4), test), (2, None))
        script = (BIN / 'debug-build.sh').read_text()
        self.assertLess(finder.PARALLEL, int(re.search(r'(?m)^LANES=(\d+)$', script)[1]))


class WholeRun(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.origin, self.work = Path(folder.name, 'origin'), Path(folder.name, 'work')
        self.run_git('init', '-q', '-b', 'main', str(self.origin))
        self.shas = [self.commit(n) for n in range(5)]
        self.run_git('clone', '-q', '--depth', '1', f'file://{self.origin}', str(self.work))
        Path(points.DB_PATH).unlink(missing_ok=True)
        db = points.db_open(points.DB_PATH)
        now = points.datetime.now(points.timezone.utc)
        for i, (sha, conclusion, sig) in enumerate(((self.shas[0], 'success', []), (self.shas[4], 'failure', FAILURES))):
            db.execute('INSERT INTO runs(id,workflow,sha,created_at,conclusion,url,cause,sig,run_attempt) VALUES(?,?,?,?,?,?,?,?,1)',
                       (i, 'full-suite.yml', sha, (now - points.timedelta(hours=2 - i)).strftime('%Y-%m-%dT%H:%M:%SZ'), conclusion, '',
                        'tests' if sig else None, json.dumps(sig)))
        for n in range(1, 5):
            db.execute("INSERT INTO items(type,number,author,created_at,merged_at,merged_by,head_sha) VALUES('pr',?,?,?,?,'carol','h')",
                       (100 + n, f'author{n}', '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z'))
        points.set_state(db, f'span:{self.shas[0]}..{self.shas[4]}', '4')
        points.set_state(db, f'pr_of:{self.shas[4]}', '104')
        db.commit()
        db.close()
        self.culprit, self.built = 2, []
        for target, name, value in ((check, 'WORKSPACE', str(self.work)), (check, 'run_build', self.build), (check, 'api', self.api),
                                    (check, 'log', lambda m: None)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def run_git(self, *args):
        return subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, n):
        (self.origin / 'n').write_text(str(n))
        self.run_git('-C', str(self.origin), 'add', 'n')
        self.run_git('-C', str(self.origin), 'commit', '-q', '-m', str(n))
        return self.run_git('-C', str(self.origin), 'rev-parse', 'HEAD')

    def build(self, name, repo, tree):
        self.assertEqual(name, f'commit-{tree}')
        self.built.append(self.shas.index(tree))
        if self.culprit is None:
            return {'state': 'error', 'errors': ['no slot']}
        return built(['a_test', 'b_test'] if self.shas.index(tree) >= self.culprit else [])

    def api(self, method, endpoint):
        sha = endpoint.split('/')[-2]
        return [{'number': 100 + self.shas.index(sha), 'merged_at': 'x', 'merge_commit_sha': sha},
                {'number': 7, 'merged_at': None, 'merge_commit_sha': sha}]

    def penalties(self):
        db = points.db_open(points.DB_PATH)
        led, breaks = points.score(db)
        waiting = points.unexplained_breaks(db)
        db.close()
        return {(e[0], e[1], e[3]) for e in led if e[1].startswith('break_')}, breaks, waiting

    def test_the_culprit_is_blamed_once_shown(self):
        blamed, _, waiting = self.penalties()
        self.assertEqual((blamed, len(waiting)), (set(), 1))
        finder.main()
        blamed, breaks, waiting = self.penalties()
        self.assertEqual(blamed, {('author2', 'break_author', 'pr#102'), ('carol', 'break_approver', 'pr#102')})
        self.assertEqual(breaks[0]['range'], {'from': self.shas[0], 'commits': 4, 'culprit': self.shas[2]})
        self.assertEqual(waiting, [])
        self.built.clear()
        finder.main()
        self.assertEqual(self.built, [])   # settled

    def test_the_collector_asks_for_a_search_only_when_one_is_needed(self):
        asked = []
        db = points.db_open(points.DB_PATH)
        self.addCleanup(db.close)
        with mock.patch.object(points.ac_request, 'request_job', asked.append), mock.patch.object(points.sys, 'platform', 'linux'):
            points.request_search(db)
            self.assertEqual(asked, ['find-breaks'])
            finder.main()
            points.request_search(db)
            self.assertEqual(asked, ['find-breaks'])
        with mock.patch.object(points.ac_request, 'request_job', side_effect=OSError('no socket')):
            points.request_search(db)   # the collection itself goes on

    def test_a_failure_not_seen_here_blames_nobody(self):
        self.culprit = 9
        finder.main()
        blamed, breaks, waiting = self.penalties()
        self.assertEqual((blamed, breaks[0]['pr'], waiting), (set(), None, []))

    def test_builds_without_a_result_are_tried_again(self):
        self.culprit = None
        for left in (1, 1, 0):
            finder.main()
            blamed, _, waiting = self.penalties()
            self.assertEqual((blamed, len(waiting)), (set(), left))


if __name__ == '__main__':
    unittest.main()
