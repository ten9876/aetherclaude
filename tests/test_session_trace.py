"""Unit tests for tetragon-dashboard.py's session -> trace attribution.

Run: python3 tests/test_session_trace.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: a transcript (or a subagent transcript of it) whose
session ID run-agent.sh recorded gets that run's trace; one named by an
unrecorded session ID gets no trace and is not stamped with the "active"
trace; eslogger events are never stamped with it either.
"""
import importlib.util
import os
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    'tetragon_dashboard', os.path.join(_HERE, '..', 'bin', 'tetragon-dashboard.py'))
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)

_FAILED = []
SID = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d'
OTHER = 'ffffffff-4e5f-4a6b-8c7d-9e0f1a2b3c4d'
PROJ = '/Users/aetherclaude/.claude/projects/-Users-aetherclaude-workspace-AetherSDR'


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


def stored(entry):
    """trace_id append_event gives an entry (captured from the DB queue)."""
    td.db_write_queue.clear()
    td.append_event(entry)
    return td.db_write_queue[-1].get('trace_id') if td.db_write_queue else 'NOT QUEUED'


def main():
    d = tempfile.mkdtemp()
    td.SESSION_TRACE_DIR = d
    with open(os.path.join(d, SID), 'w') as f:
        f.write('trace-run-a\n')
    td._session_trace.clear()

    print('session -> trace')
    check('session ID from a transcript name', td._session_id_of(f'{PROJ}/{SID}.jsonl') == SID)
    check('session ID from a subagent transcript',
          td._session_id_of(f'{PROJ}/{SID}/subagents/agent-a12.jsonl') == SID)
    check('no session ID in other names', td._session_id_of(f'{PROJ}/notes.jsonl') is None)
    check('recorded session -> its trace',
          td._session_trace_lookup(f'{PROJ}/{SID}.jsonl') == ('trace-run-a', None))
    check('subagent of a recorded session -> parent trace',
          td._session_trace_lookup(f'{PROJ}/{SID}/subagents/agent-a12.jsonl')[0] == 'trace-run-a')
    check('unrecorded session -> no trace, flagged unmapped',
          td._session_trace_lookup(f'{PROJ}/{OTHER}.jsonl')[0] is None
          and td._session_trace_unmapped(f'{PROJ}/{OTHER}.jsonl'))
    check('recorded session is not unmapped', not td._session_trace_unmapped(f'{PROJ}/{SID}.jsonl'))

    print('active-trace fallback')
    td._active_trace_id, td._active_trace_started_ts = 'trace-active', time.time() - 10
    now = td.now_utc_iso()
    base = {'time': now, 'type': 'RESPONSE', 'uid': 965, 'binary': 'claude-code', 'args': 'x',
            'policy': '', 'is_agent': True, 'source': 'claude-transcript', 'trace_id': None}
    check('event without a trace still takes the active trace', stored(dict(base)) == 'trace-active')
    check('unmapped session event takes no trace',
          stored(dict(base, _no_trace_fallback=True)) is None)
    check('flag is not stored', '_no_trace_fallback' not in (td.db_write_queue[-1] if td.db_write_queue else {}))
    check('explicit trace kept', stored(dict(base, trace_id='trace-run-a')) == 'trace-run-a')
    check('eslogger never takes the active trace',
          stored(dict(base, source='eslogger', type='FORK', binary='/bin/bash')) is None)

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        sys.exit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
