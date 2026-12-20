"""Find the PR behind a red main run that covers several commits.

Pushes to AetherSDR's main can share one Full Suite run, and then the run alone
does not say which of them broke it. This builds the commits in between in the
debug-build sandbox (ac-check@.service), a few at a time. A PR is
named only when every new failure is absent at the commit before its own and
present at its own, in two test runs each. Anything less names nobody.

The verdict is stored in the contributor database, where contributor-points.py
reads it. contributor-points.py starts this job (ac-break-finder.service).
"""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import build_check

spec = importlib.util.spec_from_file_location('contributor_points', Path(__file__).resolve().parent / 'contributor-points.py')
points = importlib.util.module_from_spec(spec)
spec.loader.exec_module(points)

MAX_TRIES = 3
MAX_COMMITS = 64
PARALLEL = 2   # fewer than debug-build.sh's LANES, so PR checks never wait for a search
BUILD_KINDS = {'compile', 'link', 'configure', 'ice'}


class NoResult(Exception):
    """A build did not finish; that says nothing about the commit."""


def outcome(result, failures):
    """'fail' if the build has all of these failures, 'pass' if it has none,
    None if it cannot tell."""
    if result['state'] == 'error':
        raise NoResult('; '.join(result.get('errors') or []) or 'no result')
    kinds = {f.split(':', 1)[0] for f in failures}
    wanted = {f.split(':', 1)[1] for f in failures}
    if not wanted or '' in wanted:
        return None
    if kinds == {'test'}:
        if result['stage'] != 'tests' or wanted & set(result['flaky']):
            return None
        bad = {f['test'] for f in result['failed']} | set(result['known'])
        if wanted <= bad:
            return 'fail'
        return None if wanted & bad or result['more_failed'] else 'pass'
    if kinds <= BUILD_KINDS:
        if result['stage'] == 'tests':
            return 'pass'
        return 'fail' if all(any(w in e for e in result['errors']) for w in wanted) else None
    return None


def next_probes(low, high, seen):
    """Up to PARALLEL untested positions that narrow low..high the most."""
    if high not in seen:
        chosen = [high]
    elif high - low == 1:
        return [] if low in seen else [low]
    else:
        chosen = []
    parts = PARALLEL - len(chosen) + 1
    return sorted({*chosen, *(low + (high - low) * k // parts for k in range(1, parts))} - {low})


def first_bad(commits, test):
    """(index of the commit where the failure starts, None), or (None, reason).
    commits[0] is the last informative run's commit and commits[-1] the red
    run's. The answer always rests on a build of both sides."""
    seen, low, high = {}, 0, len(commits) - 1
    with ThreadPoolExecutor(PARALLEL) as pool:
        while probes := next_probes(low, high, seen):
            seen.update(zip(probes, pool.map(lambda i: test(commits[i]), probes)))
            bad = [i for i, found in seen.items() if found == 'fail']
            good = [i for i, found in seen.items() if found == 'pass']
            if seen[len(commits) - 1] != 'fail':
                return None, 'the failure does not show in a build here'
            if None in seen.values():
                return None, 'a commit has only some of the failures, or not every time'
            low, high = max(good, default=0), min(bad)
            if low > high or low == high == 0:
                return None, 'the failure was there before these commits' if high == 0 else 'the failure comes and goes between these commits'
    return high, None


def commits_between(base, head):
    """base, then every commit main gained up to head, oldest first."""
    git, repo = build_check.git, build_check.WORKSPACE
    for sha in (base, head):
        if not re.fullmatch(r'[0-9a-f]{40}', sha):
            raise ValueError('not a commit id')
    main = '+refs/heads/main:refs/remotes/origin/main'
    git('fetch', '-q', '--no-tags', 'origin', main)
    for step in ('--deepen=500', '--deepen=3000', None):
        if git('merge-base', '--is-ancestor', base, head, check=False).returncode == 0:
            break
        if not step:
            raise RuntimeError(f'{base[:9]} is not an ancestor of {head[:9]}')
        git('fetch', '-q', '--no-tags', step, 'origin', main)
    return [base, *git('rev-list', '--reverse', '--first-parent', f'{base}..{head}').stdout.split()]


def pull_request(sha):
    merged = [p['number'] for p in build_check.api('GET', f'/repos/{build_check.REPO}/commits/{sha}/pulls')
              if p.get('merged_at') and p.get('merge_commit_sha') == sha]
    return merged[0] if len(merged) == 1 else None


def nobody(reason):
    return {'sha': None, 'pr': None, 'before': None, 'reason': reason}


def investigate(broken):
    """The verdict on one break; its 'pr' is None unless the cause is proven."""
    commits = commits_between(broken['range']['from'], broken['sha'])
    if not 2 <= len(commits) <= MAX_COMMITS:
        return nobody(f'{len(commits) - 1} commits to search')

    def test(sha):
        found = outcome(build_check.run_build(f'commit-{sha}', build_check.WORKSPACE, sha), broken['failures'])
        build_check.log(f"{sha[:9]}: {found or 'cannot tell'}")
        return found
    index, reason = first_bad(commits, test)
    if index is None:
        return nobody(reason)
    pr = pull_request(commits[index])
    return {'sha': commits[index], 'pr': pr, 'before': commits[index - 1], 'reason': None if pr else 'the commit has no pull request'}


def store(name, value):
    db = points.db_open(points.DB_PATH)
    points.set_state(db, name, value)
    db.commit()
    db.close()


def main():
    db = points.db_open(points.DB_PATH)
    waiting = points.unexplained_breaks(db)
    tries = {b['sha'] + b['workflow']: int(points.get_state(db, f"culprit_tries:{b['workflow']}:{b['sha']}", '0')) for b in waiting}
    db.close()
    for b in waiting:
        key = points.break_key(b['workflow'], b['range']['from'], b['sha'])
        build_check.log(f"{key}: {b['range']['commits']} commits, {', '.join(b['failures'][:5])}")
        try:
            verdict = investigate(b)
        except Exception as e:
            count = tries[b['sha'] + b['workflow']] + 1
            build_check.log(f'{key}: no verdict, try {count} of {MAX_TRIES}: {type(e).__name__}: {e}')
            store(f"culprit_tries:{b['workflow']}:{b['sha']}", str(count))
            if count < MAX_TRIES:
                continue
            verdict = nobody(f'the builds gave no result: {type(e).__name__}')
        store('culprit:' + key, json.dumps(verdict))
        build_check.log(f"{key}: " + (f"#{verdict['pr']} at {verdict['sha'][:9]}" if verdict['pr'] else f"nobody can be named: {verdict['reason']}"))
    return 0


if __name__ == '__main__':
    sys.exit(main())
