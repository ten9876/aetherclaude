"""Unit tests for breaking-main attribution in bin/contributor-points.py.

Run: python3 tests/test_contributor_breaks.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: a PR is blamed for a red run only when its commit
is the one commit since the run before, or when break_finder.py has shown that
the failure starts at its commit. When a commit lands with no run of its own (a
backlogged queue), its failure first shows on the next commit's run; until the
cause is shown, that break is recorded with its range and nobody is penalized.

Covers:
  - collect_spans stores the commit count since the previous informative run,
    skipping runner (infrastructure) failures as a base and green runs as a key
  - a one-commit span blames the run's PR (author, merger, approver)
  - a two-commit span records the break, unattributed, with no penalty
  - a span that was never collected keeps the run's PR
  - runner outages, timeouts and undiagnosed failures don't affect points
  - mixed job results keep only diagnosed breaks, including in archived runs
"""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ['CONTRIBUTOR_DB'] = os.path.join(tempfile.mkdtemp(), 'contributors.db')
spec = importlib.util.spec_from_file_location(
    'contributor_points', os.path.join(HERE, '..', 'bin', 'contributor-points.py'))
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

failures = []


def check(name, cond):
    if not cond:
        failures.append(name)


class FakeGh:
    """Answers compare requests from a table of (base, head) -> ahead_by."""
    def __init__(self, ahead):
        self.ahead, self.asked, self.calls = ahead, [], 0

    def get(self, path):
        self.calls += 1
        base, head = path.rsplit('/', 1)[1].split('...')
        self.asked.append((base, head))
        return {'ahead_by': self.ahead[(base, head)]}, None


def fresh(span_g1_r2):
    """main: green g1, red r1 (#21, alice), runner failure x1, red r2 (#22, bob)
    which adds a new failing test. span_g1_r2 is the commit count r1..r2."""
    path = os.path.join(tempfile.mkdtemp(), 'contributors.db')
    db = cp.db_open(path)
    runs = [(1, 'g1', '2026-10-20T10:00:00Z', 'success', None, '[]'),
            (2, 'r1', '2026-10-20T11:00:00Z', 'failure', 'tests', '["test:old_test"]'),
            (3, 'x1', '2026-10-20T11:30:00Z', 'failure', 'runner', '[]'),
            (4, 'r2', '2026-10-20T12:00:00Z', 'failure', 'tests', '["test:new_test", "test:old_test"]')]
    for rid, sha, at, concl, cause, sig in runs:
        db.execute('INSERT INTO runs(id,workflow,sha,created_at,conclusion,url,cause,sig) VALUES(?,?,?,?,?,?,?,?)',
                   (rid, 'full-suite.yml', sha, at, concl, f'https://example/runs/{rid}', cause, sig))
    for num, author, merger, sha, at in [(21, 'alice', 'carol', 'r1', '2026-10-20T10:59:00Z'),
                                         (22, 'bob', 'bob', 'r2', '2026-10-20T11:59:00Z')]:
        db.execute('INSERT INTO items(type,number,author,created_at,labels,title,merged_at,merged_by,head_sha,'
                   'merge_sha) VALUES("pr",?,?,?,?,?,?,?,?,?)',
                   (num, author, at, '[]', f'PR {num}', at, merger, f'head{num}', sha))
        db.execute('INSERT INTO state VALUES(?,?)', (f'pr_of:{sha}', str(num)))
    db.execute('INSERT INTO reviews(id,pr,login,state,commit_id,submitted_at) VALUES(1,21,?,?,?,?)',
               ('dave', 'APPROVED', 'head21', '2026-10-20T10:58:00Z'))
    gh = FakeGh({('g1', 'r1'): 1, ('r1', 'r2'): span_g1_r2})
    cp.collect_spans(gh, db)
    return db, gh


def penalties(led):
    return {(login, rule, ref) for login, rule, at, ref, *_ in led if rule in cp.BREAK_RULES}


# Span collection.
db, gh = fresh(2)
check('compare asked for each red run since the previous informative run',
      sorted(gh.asked) == [('g1', 'r1'), ('r1', 'r2')])
check('span stored', db.execute("SELECT value FROM state WHERE name='span:r1..r2'").fetchone() == ('2',))
gh2 = FakeGh({})
cp.collect_spans(gh2, db)
check('stored spans are not fetched again', gh2.asked == [])

# Two commits since the run before: recorded, nobody blamed.
led, breaks = cp.score(db)
b2 = next((b for b in breaks if b['sha'] == 'r2'), None)
check('multi-commit break recorded', b2 is not None and b2['new'] == ['new_test'])
check('multi-commit break unattributed', b2 is not None and b2['pr'] is None)
check('multi-commit break carries its range', b2 is not None and b2.get('range') == {'from': 'r1', 'commits': 2})
check('no penalty for the multi-commit run', not any(ref == 'pr#22' for _, _, ref in penalties(led)))
check('one-commit break still blamed', {('alice', 'break_author', 'pr#21'), ('carol', 'break_merger', 'pr#21'),
                                        ('dave', 'break_approver', 'pr#21')} <= penalties(led))

# One commit since the run before: the run's PR is blamed.
db, _ = fresh(1)
led, breaks = cp.score(db)
check('one-commit span blames the PR', ('bob', 'break_author', 'pr#22') in penalties(led))
check('one-commit break has no range', 'range' not in next(b for b in breaks if b['sha'] == 'r2'))

# Penalties stay on the person (net points) and are reported per board in
# 'deducted', so window totals can leave them out.
db, _ = fresh(3)
led, _ = cp.score(db)
st = {r['login']: r for r in cp.standings(db, led)}
def neg(r, rules):
    return -sum(e['points'] for e in r['events'] if e['points'] < 0 and e['rule'] in rules)
alice, carol, dave = st.get('alice'), st.get('carol'), st.get('dave')
check('author penalty deducted on the contributor board',
      alice is not None and alice['deducted']['contributor'] == neg(alice, {'break_author', 'spam'}) > 0)
check('merger/approver penalties deducted on the steward board',
      carol is not None and dave is not None
      and carol['deducted']['steward'] == neg(carol, cp.STEWARD_RULES) > 0
      and dave['deducted']['steward'] == neg(dave, cp.STEWARD_RULES) > 0)
check('person keeps the net score',
      alice is not None and alice['total'] == sum(e['points'] for e in alice['events']))
check('penalty-free person has nothing deducted',
      all(sum(r['deducted'].values()) == 0 for r in st.values()
          if not any(e['points'] < 0 for e in r['events'])))

# Span never collected: unchanged behavior.
db, _ = fresh(3)
db.execute("DELETE FROM state WHERE name='span:r1..r2'")
led, _ = cp.score(db)
check('uncollected span keeps the PR', ('bob', 'break_author', 'pr#22') in penalties(led))


class FakeJobs:
    def __init__(self, jobs, logs):
        self.jobs, self.logs = jobs, logs
        self.job_requests, self.log_requests = [], []

    def pages(self, path):
        self.job_requests.append(path)
        yield from self.jobs

    def job_log(self, job_id):
        self.log_requests.append(job_id)
        return self.logs[job_id]


run = {'id': 2, 'status': 'completed', 'conclusion': 'failure', 'run_attempt': 1, 'head_sha': 'r1',
       'created_at': '2026-10-20T11:00:00Z', 'html_url': 'https://example/runs/2', 'head_branch': 'main'}
job = {'id': 101, 'name': 'build', 'conclusion': 'failure', 'runner_id': 17}
compile_error = 'src/radio.cpp:20:8: error: undeclared identifier\n'
no_runner = '##[error]The job was not acquired by Runner of type hosted even after multiple attempts.\n'
job_timeout = '##[error]The job has exceeded the maximum execution time.\n'

# Replace the first failure under test, followed by a green run mapped to a PR.
db, _ = fresh(1)
db.execute("UPDATE runs SET conclusion='success', cause=NULL, sig='[]' WHERE id=4")
for description, data, log in (
    ('runner not allocated', {'runner_id': None}, ''),
    ('runner shortage in the job log', {}, compile_error + no_runner),
    ('job-level timeout', {'conclusion': 'timed_out'}, compile_error),
    ('step timeout in a failed job', {'steps': [{'conclusion': 'timed_out'}]}, compile_error),
    ('timeout in the job log', {}, compile_error + job_timeout),
    ('cancelled job log', {}, compile_error + '##[error]The operation was canceled.\n'),
    ('generic job error', {}, '##[error]Process completed with exit code 1.\n'),
    ('missing log', {}, ''),
):
    db.execute('UPDATE runs SET run_attempt=NULL WHERE id=2')
    gh = FakeJobs([dict(job, **data)], {job['id']: log})
    cp.collect_main_ci_run(gh, db, 'full-suite.yml', run)
    led, breaks = cp.score(db)
    check(f'{description} does not count as a break', not breaks and not penalties(led))
    check(f'{description} earns no repair points', not any(e[1] == 'main_fixed' for e in led))

# The missing log is retried; an actual test failure in a separate job
# still counts, regardless of which job GitHub lists first.
timed_out = dict(job, id=102, name='macOS', conclusion='timed_out')
failed_test = 'The following tests FAILED:\n  1 - TestRadio (Timeout)\n'
gh = FakeJobs([timed_out, job], {101: failed_test})
cp.collect_main_ci_run(gh, db, 'full-suite.yml', run)
led, breaks = cp.score(db)
check('test timeout counts when the job returns a test failure',
      len(breaks) == 1 and breaks[0]['new'] == ['TestRadio'] and ('alice', 'break_author', 'pr#21') in penalties(led))
check('only failing jobs with runner evidence are diagnosed', gh.log_requests == [101])
cp.collect_main_ci_run(gh, db, 'full-suite.yml', run)
check('classified attempt is cached', len(gh.job_requests) == 1)

retry = FakeJobs([timed_out], {})
cp.collect_main_ci_run(retry, db, 'full-suite.yml', dict(run, run_attempt=2))
check('rerun uses its own jobs and replaces the previous verdict',
      retry.job_requests == [f'repos/{cp.REPO}/actions/runs/2/attempts/2/jobs?per_page=100'] and not cp.score(db)[1])

# An archived verdict could include a generic failure or compiler output
# from a job that GitHub never completed. Rechecking keeps actual failures.
db, _ = fresh(1)
db.execute('UPDATE runs SET cause=?, sig=? WHERE id=2', ('compile', '["compile:src/radio.cpp"]'))
cp.store_ci_log(db, run, job, compile_error + no_runner)
second_run = dict(run, id=4, head_sha='r2')
cp.store_ci_log(db, second_run, dict(job, id=103), 'The following tests FAILED:\n  2 - new_test (Failed)\n')
cp.store_ci_log(db, second_run, dict(job, id=104), job_timeout)
db.execute('UPDATE runs SET sig=? WHERE id=4', ('["test:new_test", "timeout:macOS"]',))
cp.reclassify_ci_history(db)
led, breaks = cp.score(db)
check('archive recheck clears mistaken historical deductions', not any(ref == 'pr#21' for _, _, ref in penalties(led)))
check('archive recheck retains independent test evidence',
      len(breaks) == 1 and breaks[0]['pr'] == 22 and breaks[0]['new'] == ['new_test'])
changes = db.total_changes
cp.reclassify_ci_history(db)
check('archive recheck runs once', db.total_changes == changes)
db.execute('UPDATE runs SET cause=?, sig=? WHERE id=2', ('unknown', '["unknown:build"]'))
check('legacy unknown failures are ignored without a backfill', [b['pr'] for b in cp.score(db)[1]] == [22])

if failures:
    for f in failures:
        print('FAIL', f)
    sys.exit(1)
print('all contributor break checks passed')
