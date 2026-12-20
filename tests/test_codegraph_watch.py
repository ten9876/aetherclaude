"""Unit tests for tetragon-dashboard.py's codegraph freshness watch.

Run: python3 tests/test_codegraph_watch.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: a graph behind HEAD is a problem when the refresh
job's last run failed or the graph is older than CODEGRAPH_MAX_AGE; a graph
at HEAD, a refresh in progress, or a fresh graph behind HEAD is not.
"""
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    'tetragon_dashboard', os.path.join(_HERE, '..', 'bin', 'tetragon-dashboard.py'))
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)

_FAILED = []
NOW = 1_800_000_000.0           # 2027-01-15T08:00:00Z
FRESH = '2027-01-15T02:00:00Z'  # 6 h before NOW
OLD = '2027-01-13T08:00:00Z'    # 48 h before NOW
OK_JOB = {'state': 'not running', 'last_exit': '0'}


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


def main():
    p = td._codegraph_problem
    print('codegraph watch')
    check('missing refresh job', p({'loaded': False}, 'aaa', 'aaa', OLD, NOW)[0] == 'unavailable')
    check('at HEAD: fine even if old', p(OK_JOB, 'aaa', 'aaa', OLD, NOW) is None)
    check('behind HEAD but fresh and last run ok: fine', p(OK_JOB, 'aaa', 'bbb', FRESH, NOW) is None)
    r = p(OK_JOB, 'aaa11111', 'bbb22222', OLD, NOW)
    check('behind HEAD and older than the limit: stale', r and r[0] == 'stale' and '48 h' in r[1], r)
    r = p({'state': 'not running', 'last_exit': '127'}, 'aaa11111', 'bbb22222', FRESH, NOW)
    check('behind HEAD after a failed run: failing', r and r[0] == 'failing' and '127' in r[1], r)
    check('refresh running: wait', p({'state': 'running', 'last_exit': '1'}, 'a', 'b', OLD, NOW) is None)
    check('never-run job counts as not failed',
          p({'state': 'not running', 'last_exit': '(never exited)'}, 'a', 'b', FRESH, NOW) is None)
    check('missing HEAD or metadata: no claim',
          p(OK_JOB, '', 'b', OLD, NOW) is None and p(OK_JOB, 'a', '', OLD, NOW) is None)
    check('unparseable build time: no claim', p(OK_JOB, 'a', 'b', 'garbage', NOW) is None)

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        sys.exit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
