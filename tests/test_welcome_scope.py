"""The first-timer welcome costs no GitHub search for known authors.

Run: python3 tests/test_welcome_scope.py
skill_welcome_first_timers from run-agent.sh runs against a stand-in
github_api. A run for one issue or PR looks only at that number and stops
on a plain issue; only a scheduled run lists the open PRs. An author found
to have a merged PR is remembered, so the next run does not search again.
"""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def shell_function(name):
    script = (ROOT / 'bin/run-agent.sh').read_text()
    start = script.index(f'{name}() {{')
    return script[start:script.index('\n}\n', start) + 3]


STUBS = r'''
set -euo pipefail
REPO=o/r
log() { echo "LOG $*" >> "$CALLS"; }
sleep() { :; }
claim_acquire() { return 0; }
post_bot_comment() { echo "POST $1" >> "$CALLS"; echo '{"html_url":"https://x/1"}'; }
get_state() { jq -r ".\"$1\" // \"\"" "$STATE_FILE"; }
set_state() { local t; t=$(mktemp); jq --arg k "$1" --arg v "$2" '.[$k] = $v' "$STATE_FILE" > "$t" && mv "$t" "$STATE_FILE"; }
github_api() {
    echo "API $2" >> "$CALLS"
    case "$2" in
        /repos/o/r/pulls/5) echo '{"message":"Not Found","status":"404"}' ;;
        /repos/o/r/pulls/7) echo '{"number":7,"user":{"login":"newbie","type":"User"},"author_association":"CONTRIBUTOR"}' ;;
        /repos/o/r/pulls\?*) echo '[{"number":7,"user":{"login":"newbie","type":"User"},"author_association":"CONTRIBUTOR"},{"number":8,"user":{"login":"fresh","type":"User"},"author_association":"NONE"}]' ;;
        *search/issues*newbie*) echo '{"total_count":3}' ;;
        *search/issues*) echo '{"total_count":0}' ;;
        */comments*) echo '[]' ;;
        *) echo '{}' ;;
    esac
}
'''


class Welcome(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.state = self.dir / 'state.json'
        self.state.write_text('{}')

    def run_skill(self, lock_key):
        calls = self.dir / 'calls'
        calls.write_text('')
        env = {'PATH': '/usr/bin:/bin', 'CALLS': str(calls), 'STATE_FILE': str(self.state), 'LOCK_KEY': lock_key,
               'TMPDIR': str(self.dir)}
        program = STUBS + shell_function('skill_welcome_first_timers') + 'skill_welcome_first_timers token\n'
        p = subprocess.run(['bash', '-c', program], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return calls.read_text().splitlines()

    def test_a_plain_issue_gets_no_sweep_and_no_search(self):
        calls = self.run_skill('issue-5')
        self.assertEqual([c for c in calls if c.startswith('API')], ['API /repos/o/r/pulls/5'])
        self.assertIn('LOG Welcome: #5 is not a PR, nothing to do', calls)

    def test_a_comment_on_a_pr_checks_only_that_pr_and_remembers_the_author(self):
        first = self.run_skill('issue-7')
        self.assertEqual(sum('search/issues' in c for c in first), 1)
        self.assertFalse(any(c.startswith('API /repos/o/r/pulls?') for c in first))
        self.assertEqual(json.loads(self.state.read_text()), {'contributor:newbie': 'merged'})
        again = self.run_skill('pr-7')
        self.assertEqual([c for c in again if c.startswith('API')], ['API /repos/o/r/pulls/7'])

    def test_a_scheduled_run_sweeps_and_welcomes_a_first_timer(self):
        calls = self.run_skill('global')
        self.assertIn('API /repos/o/r/pulls?state=open&sort=created&direction=desc&per_page=30', calls)
        self.assertIn('POST /repos/o/r/issues/8/comments', calls)
        self.assertEqual(json.loads(self.state.read_text()),
                         {'contributor:newbie': 'merged', 'welcomed:fresh': '8'})


if __name__ == '__main__':
    unittest.main()
