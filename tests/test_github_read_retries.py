"""GitHub reads survive a dropped connection; writes are never repeated.

Run: python3 tests/test_github_read_retries.py
bin/gh-request.py runs against a local HTTPS-less stand-in: its opener is
replaced through a sitecustomize module so no network is used. The
run-agent.sh checks for an earlier review or comment skip the item, instead
of ending the run, when GitHub's answer is an error object.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]

FAKE = textwrap.dedent('''
    import io, json, os, urllib.error, urllib.request, time
    plan = json.loads(os.environ['FAKE_PLAN'])
    calls = []
    time.sleep = lambda s: calls.append(('sleep', s))
    class Opener:
        def open(self, req, timeout=None):
            step = plan[min(len([c for c in calls if c[0] == 'open']), len(plan) - 1)]
            calls.append(('open', req.get_method()))
            with open(os.environ['FAKE_LOG'], 'w') as f:
                json.dump(calls, f)
            if step == 'drop':
                raise urllib.error.URLError('EOF occurred in violation of protocol')
            if isinstance(step, int):
                raise urllib.error.HTTPError(req.full_url, step, 'x', {}, io.BytesIO(b'{"message": "x"}'))
            return io.BytesIO(json.dumps(step).encode())
    urllib.request.build_opener = lambda *a: Opener()
''')


def request(method, plan):
    with tempfile.TemporaryDirectory() as d:
        Path(d, 'sitecustomize.py').write_text(FAKE)
        log = Path(d, 'calls.json')
        env = {**os.environ, 'PYTHONPATH': d, 'FAKE_PLAN': json.dumps(plan), 'FAKE_LOG': str(log), 'AC_LOGS': d,
               'HTTPS_PROXY': ''}
        args = [sys.executable, str(ROOT / 'bin/gh-request.py'), method, '/repos/x/y/pulls/1/reviews']
        if method != 'GET':
            body = Path(d, 'body.json')
            body.write_text('{}')
            args.append(str(body))
        p = subprocess.run(args, input='token\n', capture_output=True, text=True, env=env, timeout=30)
        calls = json.loads(log.read_text())
    return p, [c for c in calls if c[0] == 'open'], [c[1] for c in calls if c[0] == 'sleep']


class Retries(unittest.TestCase):
    def test_a_read_is_tried_again_after_a_dropped_connection(self):
        p, opens, waits = request('GET', ['drop', 503, [{'user': {'login': 'a'}}]])
        self.assertEqual((p.returncode, json.loads(p.stdout), len(opens), waits), (0, [{'user': {'login': 'a'}}], 3, [2, 5]))

    def test_a_read_that_keeps_failing_reports_an_error_object(self):
        p, opens, _ = request('GET', ['drop'])
        self.assertEqual((p.returncode, len(opens)), (0, 3))
        self.assertIn('error', json.loads(p.stdout))

    def test_client_errors_and_writes_are_not_repeated(self):
        for method, plan in (('GET', [404]), ('POST', ['drop']), ('POST', [503])):
            p, opens, waits = request(method, plan)
            self.assertEqual((p.returncode, len(opens), waits), (0, 1, []), (method, plan))


class Checks(unittest.TestCase):
    def test_an_error_object_skips_the_item_instead_of_ending_the_run(self):
        script = (ROOT / 'bin/run-agent.sh').read_text()
        for marker in ('# Skip if already reviewed', '# Skip if already commented'):
            start = script.index(marker)
            jq = script[script.index("jq '", start) + 4:script.index("')", start)]
            for reply, want in (('{"error": "EOF", "kind": "URLError"}', '-1'), ('[]', '0'),
                                ('[{"user": {"login": "aethersdr-agent[bot]"}}]', '1')):
                out = subprocess.run(['bash', '-o', 'pipefail', '-ec', f"echo '{reply}' | jq '{jq}'"],
                                     capture_output=True, text=True)
                self.assertEqual((out.returncode, out.stdout.strip()), (0, want), (marker, reply))


if __name__ == '__main__':
    unittest.main()
