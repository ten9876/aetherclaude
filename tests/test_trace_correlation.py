"""Unit tests for tetragon-dashboard.py's run tracking and trace backfill.

Run: python3 tests/test_trace_correlation.py
Exits non-zero on any failure with a one-line summary per case.

The invariants under test: an active-trace-id file only counts while its
run's lockfile names a live PID; the correlator's time-window pass claims an
untraced row only when exactly one run's window covers it, and never a
claude-transcript row; scanner result tables keep RESULT_RETENTION_DAYS.
"""
import importlib.util
import os
import sqlite3
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    'tetragon_dashboard', os.path.join(_HERE, '..', 'bin', 'tetragon-dashboard.py'))
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)

_FAILED = []


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


def dead_pid():
    p = subprocess.Popen([sys.executable, '-c', 'pass'])
    p.wait()
    return p.pid


def main():
    d = tempfile.mkdtemp()
    td.ORCH_LOCK_FMT = os.path.join(d, 'aetherclaude-{}.lock')
    td.ACTIVE_TRACE_PREFIX = os.path.join(d, 'active-trace-id.')

    def write(path, text):
        with open(path, 'w') as f:
            f.write(text)

    print('run liveness')
    write(td.ORCH_LOCK_FMT.format('pr-1'), f'{os.getpid()}\n')
    write(td.ORCH_LOCK_FMT.format('pr-2'), f'{dead_pid()}\n')
    write(td.ORCH_LOCK_FMT.format('pr-4'), 'garbage\n')
    check('lockfile with a live PID', td._orchestrator_alive('pr-1'))
    check('lockfile with a dead PID', not td._orchestrator_alive('pr-2'))
    check('no lockfile (left by a power loss)', not td._orchestrator_alive('pr-3'))
    check('unreadable lockfile', not td._orchestrator_alive('pr-4'))
    for key, tid in (('pr-1', 'aaaaaaaa-live'), ('pr-2', 'bbbbbbbb-dead'), ('pr-3', 'cccccccc-gone')):
        write(td.ACTIVE_TRACE_PREFIX + key, tid + '\n')
    td._trace_prefix_to_full.clear()
    current, best = td._live_active_traces()
    check('only the live run counts as active', current == {'aaaaaaaa-live'} and best == 'aaaaaaaa-live',
          f'{current} {best}')
    check('stale runs are not registered as prefixes', set(td._trace_prefix_to_full) == {'aaaaaaaa'},
          str(td._trace_prefix_to_full))

    print('exclusive windows')
    seg = td._exclusive_segments
    check('disjoint windows kept whole',
          seg([('a', '10', '20'), ('b', '30', '40')]) == {'a': [('10', '20')], 'b': [('30', '40')]})
    check('an overlap belongs to neither',
          seg([('a', '10', '30'), ('b', '20', '40')]) == {'a': [('10', '20')], 'b': [('30', '40')]})
    check('a window inside another: the outer keeps both sides, the inner nothing',
          seg([('a', '10', '50'), ('b', '20', '30')]) == {'a': [('10', '20'), ('30', '50')]})

    print('time-window backfill')
    td.EVENTS_DB = os.path.join(d, 'events.db')
    td.init_db()
    c = sqlite3.connect(td.EVENTS_DB)
    now = td.datetime.now(td.timezone.utc).replace(tzinfo=None)
    ts = lambda s: (now - td.timedelta(seconds=s)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    rows = [  # (seconds ago, source, type, trace, args)
        (600, 'webhook', 'WEBHOOK', 'run-a-0001-trace', 'a starts'),
        (300, 'skill-dispatch', 'SKILL', 'run-a-0001-trace', 'a ends'),
        (450, 'webhook', 'WEBHOOK', 'run-b-0002-trace', 'b starts'),
        (100, 'skill-dispatch', 'SKILL', 'run-b-0002-trace', 'b ends'),
        (500, 'defenseclaw', 'DEFENSE', None, 'only a'),
        (350, 'defenseclaw', 'DEFENSE', None, 'a and b'),
        (200, 'defenseclaw', 'DEFENSE', None, 'only b'),
        (520, 'claude-transcript', 'RESPONSE', None, 'unmapped session'),
        (3000, 'defenseclaw', 'DEFENSE', None, 'no run'),
    ]
    for ago, src, ty, tr, args in rows:
        c.execute(td._EVENT_INSERT_SQL, (ts(ago), ty, 965, 'x', args, '', 1, src, tr))
    c.commit()
    td.db_trace_backfill_once(c)
    got = dict(c.execute('SELECT args, trace_id FROM events'))
    c.close()
    check('a row inside one run is claimed by it', got['only a'] == 'run-a-0001-trace' and got['only b'] == 'run-b-0002-trace',
          str(got))
    check('a row inside two runs stays untraced', got['a and b'] is None, str(got['a and b']))
    check('an unmapped transcript row stays untraced', got['unmapped session'] is None)
    check('a row outside every run stays untraced', got['no run'] is None)

    print('scanner result retention')
    c = sqlite3.connect(td.EVENTS_DB)
    for t in td.RESULT_TABLES:
        extra = "prompt_name, analyzer, " if t == 'prompt_findings' else ''
        for days in (200, 120, 91, 89, 1):
            c.execute(f"INSERT INTO {t} ({extra}scan_time) VALUES "
                      f"({'?, ?, ' if extra else ''}datetime('now', ?))",
                      (('p', 'yara') if extra else ()) + (f'-{days} days',))
    c.commit(); c.close()
    td.RESULT_PRUNE_BATCH = 2
    out = td.prune_result_tables()
    left = {t: sqlite3.connect(td.EVENTS_DB).execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0]
            for t in td.RESULT_TABLES}
    check('rows older than 90 days go, in batches', out == {t: 3 for t in td.RESULT_TABLES}, str(out))
    check('newer rows stay', left == {t: 2 for t in td.RESULT_TABLES}, str(left))

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        sys.exit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
