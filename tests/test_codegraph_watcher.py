"""Unit tests for bin/codegraph-watcher.py.

Run: python3 tests/test_codegraph_watcher.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: the watcher kicks a refresh when HEAD moves, never
stacks kicks inside MIN_INTERVAL, and kicks the same SHA again only after
RETRY_AFTER has passed without it being indexed.
"""
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    'codegraph_watcher', os.path.join(_HERE, '..', 'bin', 'codegraph-watcher.py'))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

_FAILED = []
NOW = 1_800_000_000.0


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


def scenario(head, indexed, state, kick_rc=0):
    kicks, writes = [], []
    w.current_head = lambda: head
    w.recorded_head = lambda: indexed
    w.read_state = lambda: state
    w.write_state = lambda sha: writes.append(sha)
    w.kick_refresh = lambda: (kicks.append(1), kick_rc)[1]
    w.log = lambda msg: None
    w.time.time = lambda: NOW
    rc = w.main()
    return rc, len(kicks), writes


def main():
    print('codegraph watcher')
    check('in sync: nothing', scenario('b', 'b', ('', 0)) == (0, 0, []))
    check('new SHA: kick and record', scenario('c', 'b', ('b', NOW - 3600)) == (0, 1, ['c']))
    check('new SHA inside MIN_INTERVAL: back off',
          scenario('c', 'b', ('b', NOW - 60)) == (0, 0, []))
    check('same SHA, recently kicked: wait',
          scenario('c', 'b', ('c', NOW - 3600)) == (0, 0, []))
    check('same SHA, still not indexed after RETRY_AFTER: retry',
          scenario('c', 'b', ('c', NOW - w.RETRY_AFTER - 1)) == (0, 1, ['c']))
    check('failed kick is not recorded',
          scenario('d', 'b', ('c', NOW - 3600), kick_rc=113) == (113, 1, []))
    check('no HEAD: skip', scenario('', 'b', ('', 0)) == (0, 0, []))

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        sys.exit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
