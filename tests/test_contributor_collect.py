"""Tests for a whole collection run of bin/contributor-points.py against a fake GitHub.

Run: python3 tests/test_contributor_collect.py
Exits non-zero on any failure with a one-line summary per case.

The invariants under test:
  - the database is never locked while the collector waits, for an API answer
    or for its own throttle, so the dashboard can always store a webhook;
  - a run cut off at any API call, then run again, stores the same facts as
    one or two runs that were never interrupted (a second run adds the commits
    of a PR the first one found late).
"""
import contextlib
import email.message
import importlib.util
import io
import json
import os
import sqlite3
import sys
import tempfile
import urllib.error
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    'contributor_points', os.path.join(HERE, '..', 'bin', 'contributor-points.py'))
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

failures = []


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f': {detail}'))
    if not cond:
        failures.append(name)


SINCE = '2026-10-01T00:00:00Z'
alice, bob, carol = ({'login': n, 'type': 'User', 'avatar_url': ''} for n in ('alice', 'bob', 'carol'))


def pull(number, author, at):
    return {'number': number, 'user': author, 'created_at': '2026-10-01T11:00:00Z', 'updated_at': at, 'closed_at': at,
            'merged_at': at, 'merged_by': carol, 'labels': [], 'title': f'PR {number}', 'body': 'Fixes #10',
            'head': {'sha': f'head{number}'}, 'merge_commit_sha': f'merge{number}', 'base': {'ref': 'main'}}


PULLS = {11: pull(11, bob, '2026-10-02T09:00:00Z'), 13: pull(13, alice, '2026-10-02T10:00:00Z'),
         21: pull(21, bob, '2026-10-02T11:00:00Z')}   # 21 is in no feed: found through a commit
ISSUE = {'number': 10, 'user': alice, 'created_at': '2026-10-01T10:00:00Z', 'updated_at': '2026-10-01T10:00:00Z',
         'closed_at': None, 'labels': [], 'title': 'Crash', 'body': 'It crashes'}
RUNS = [{'id': 900 + i, 'status': 'completed', 'conclusion': c, 'run_attempt': 1, 'head_sha': s, 'head_branch': 'main',
         'event': 'push', 'created_at': f'2026-10-02T1{i}:00:00Z', 'html_url': '', 'path': '.github/workflows/ci.yml'}
        for i, (s, c) in enumerate([('s0', 'success'), ('s1', 'failure'), ('s2', 'success')])]
JOBS = [{'id': j, 'name': f'linux {j}', 'conclusion': 'failure', 'runner_id': 1, 'completed_at': '2026-10-02T12:00:00Z',
         'steps': [{'conclusion': 'failure'}]} for j in (71, 72)]
LOG = ('50% tests passed, 1 tests failed out of 2\n\nThe following tests FAILED:\n'
       '\t  2 - tuner_test (Failed)\nErrors while running CTest\n')


def graphql(query, v):
    if 'closingIssuesReferences' in query:
        return {'repository': {'pullRequest': {'closingIssuesReferences': {'nodes': [{'number': 10}]}}}}
    if 'discussions' in query:
        person = {'login': 'alice', 'avatarUrl': '', '__typename': 'User'}
        page = 2 if v['c'] else 1
        return {'repository': {'discussions': {
            'pageInfo': {'hasNextPage': page == 1, 'endCursor': 'next'},
            'nodes': [{'number': 30 + page, 'updatedAt': '2026-10-03T00:00:00Z', 'createdAt': '2026-10-02T00:00:00Z',
                       'title': 'How?', 'bodyText': 'Question', 'author': person, 'answer': {'author': {'login': 'bob'}},
                       'answerChosenAt': '2026-10-03T00:00:00Z', 'comments': {'nodes': []}}]}}}
    return {'account': {'transactions': {'totalCount': 2, 'nodes': [
        {'id': f"t{v['offset']}", 'createdAt': '2026-10-02T00:00:00Z', 'amount': {'valueInCents': 500, 'currency': 'USD'},
         'isRefunded': False, 'fromAccount': {'slug': 'dan', 'name': 'Dan', 'type': 'INDIVIDUAL'}}]}}}


def rest(path, page):
    """The answer to one REST call: (body, has another page)."""
    tail = path.split('AetherSDR/', 1)[-1].split('/')
    if path.startswith('orgs/'):
        return [carol], False
    if path.startswith('users/'):
        return {'name': path[6:], 'bio': '', 'created_at': '2020-01-01T00:00:00Z'}, False
    if path.startswith('search/'):
        return {'items': [{'number': 11}]}, False
    if tail == ['releases']:
        return [{'tag_name': 'v1', 'published_at': '2026-10-01T00:00:00Z', 'author': carol}], False
    if tail == ['issues']:
        return ([ISSUE, dict(PULLS[11], pull_request={})] if page == 1 else [dict(PULLS[13], pull_request={})]), page == 1
    if tail == ['issues', 'comments']:
        return [{'id': 500 + page, 'user': bob, 'issue_url': 'x/issues/10', 'created_at': '2026-10-02T00:00:00Z',
                 'body': 'This happens on every start'}], page == 1
    if tail == ['issues', 'events']:
        return [{'id': 1, 'event': 'labeled', 'label': {'name': 'bug'}, 'actor': carol, 'issue': {'number': 10},
                 'created_at': '2026-10-02T00:00:00Z'}], False
    if tail[0] == 'pulls':
        n = int(tail[1])
        if len(tail) == 2:
            return PULLS[n], False
        return {'files': [{'filename': 'tests/a.cpp'}],
                'commits': [{'sha': f'c{n}', 'author': bob, 'committer': bob, 'commit': {'author': {'date': SINCE}}}],
                'reviews': [{'id': n * 10 + page, 'user': carol, 'state': 'APPROVED', 'commit_id': f'head{n}',
                             'submitted_at': '2026-10-02T08:00:00Z', 'body': 'Good'}],
                'comments': [{'id': n * 100, 'user': carol, 'pull_request_review_id': n * 10 + 1, 'body': 'Nit',
                              'created_at': '2026-10-02T08:00:00Z', 'path': 'a.cpp', 'line': 1}],
                }[tail[2]], tail[2] == 'reviews' and page == 1
    if tail[0] == 'commits':
        return [PULLS[21 if tail[1] == 's1' else 11]], False
    if tail[0] == 'compare':
        return {'ahead_by': 1}, False
    if tail[:2] == ['actions', 'workflows']:
        return {'workflow_runs': RUNS if tail[2] == 'ci.yml' else []}, False
    if tail[:2] == ['actions', 'runs']:
        return {'jobs': JOBS if tail[2] == '901' else []}, False
    raise AssertionError('unexpected call: ' + path)


class Cut(BaseException):
    """The process dies during this API call."""


class Answer(io.BytesIO):
    headers = None


class Network:
    """Stands in for every urllib opener and for time.sleep."""

    def __init__(self, path, cut_at=None):
        self.cut_at, self.calls, self.waits, self.locked = cut_at, 0, 0, []
        self.writer = sqlite3.connect(path, timeout=0)

    def probe(self, where):
        self.waits += 1
        try:
            cp.record_webhook(self.writer, f'probe-{id(self)}-{self.waits}', 'ping',
                              json.dumps({'repository': {'full_name': 'someone/else'}}))
        except sqlite3.OperationalError as e:
            self.locked.append(f'{where} ({e})')

    def sleep(self, seconds):
        self.probe('throttle')

    def open(self, req, timeout=None):
        self.calls += 1
        url = urllib.parse.urlparse(req.full_url)
        self.probe(url.path)
        if self.calls == self.cut_at:
            raise Cut()
        headers = email.message.Message()
        if url.path.endswith('/logs'):
            headers['Location'] = 'https://storage.example/log'
            raise urllib.error.HTTPError(req.full_url, 302, 'Found', headers, None)
        if url.netloc == 'storage.example':
            body = LOG
        elif url.path.startswith('/graphql'):
            sent = json.loads(req.data)
            body = json.dumps({'data': graphql(sent['query'], sent['variables'])})
        else:
            page = int(urllib.parse.parse_qs(url.query).get('page', ['1'])[0])
            answer, more = rest(url.path.lstrip('/'), page)
            body = json.dumps(answer)
            headers['ETag'] = f'"{url.path}{page}"'
            if req.get_header('If-none-match') == headers['ETag']:
                raise urllib.error.HTTPError(req.full_url, 304, 'Not Modified', headers, None)
            if more:
                headers['Link'] = f'<{req.full_url}&page=2>; rel="next"'
        answer = Answer(body.encode())
        answer.headers = headers
        return answer


def run(path, cut_at=None):
    net = Network(path, cut_at)
    cp.urllib.request.build_opener = lambda *a: net
    cp.time.sleep = net.sleep
    db = cp.db_open(path)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            cp.collect(cp.GH('token', None, 1000, db), db, SINCE)
        done = True
    except Cut:
        done = False
    db.close()   # what was not committed is lost, as when the process dies
    net.writer.close()
    return net, done


def fresh(folder, name):
    """A database in hourly use: PR 11's merge has already come by webhook."""
    path = os.path.join(folder, name)
    db = cp.db_open(path)
    cp.record_webhook(db, 'd1', 'pull_request', json.dumps(
        {'action': 'closed', 'pull_request': PULLS[11], 'sender': carol, 'repository': {'full_name': cp.REPO}}))
    now = cp.datetime.now(cp.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    for name, value in (('full_reconcile_at', now), ('bodies_v', '1'), ('logs_v', '1'), ('events_v', '2'), ('base_v', '1')):
        cp.set_state(db, name, value)
    db.commit()
    db.close()
    return path


CLOCKS = {'detail_at', 'fetched_at', 'first_seen', 'last_seen'}


def facts(path):
    db = sqlite3.connect(path)
    out = {}
    for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        if table in ('http_cache', 'webhook_events'):
            continue
        cur = db.execute(f'SELECT * FROM {table}')
        keep = [i for i, c in enumerate(cur.description) if c[0] not in CLOCKS]
        out[table] = sorted(repr([row[i] for i in keep]) for row in cur
                            if not (table == 'state' and row[0] in ('cursor', 'full_reconcile_at')))
    db.close()
    return out


with tempfile.TemporaryDirectory() as folder:
    path = fresh(folder, 'whole.db')
    whole, done = run(path)
    want = facts(path)
    check('the run completes', done)
    check('every kind of fact is collected', all(want[t] for t in (
        'items', 'reviews', 'review_comments', 'comments', 'labels', 'answers', 'releases', 'runs', 'first_merges',
        'pr_commits', 'ci_logs', 'profiles', 'oc_contributions', 'codeowners')), [t for t in want if not want[t]])
    check('the PR behind the break is found', any(row.startswith("['pr', 21,") for row in want['items']), want['items'])
    check('a webhook can be stored during every wait', not whole.locked,
          f'locked in {len(whole.locked)} of {whole.waits} waits, first {whole.locked[:3]}')

    run(path)
    settled = facts(path)
    wrong = []
    for n in range(1, whole.calls + 1):
        path = fresh(folder, f'cut{n}.db')
        _, done = run(path, cut_at=n)
        again, finished = run(path)
        got = facts(path)
        if done or not finished or got not in (want, settled):
            wrong.append((n, [t for t in want if got[t] not in (want[t], settled[t])]))
    check(f'a run cut off at any of its {whole.calls} API calls is repaired by the next', not wrong, wrong[:5])

if failures:
    print(f'{len(failures)} failed')
    sys.exit(1)
print('all contributor collection checks passed')
