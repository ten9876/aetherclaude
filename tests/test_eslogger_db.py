"""Unit tests for tetragon-dashboard.py's separate eslogger database.

Run: python3 tests/test_eslogger_db.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: eslogger rows are written to, read from and
capped in ESLOGGER_DB only, without a trace; every other source stays in
EVENTS_DB, whose history eslogger's volume can no longer evict; rows left in
events.db from before the split move over once, ids kept.
"""
import importlib.util
import os
import sqlite3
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


def q(path, sql, *args):
    c = sqlite3.connect(path)
    try:
        return c.execute(sql, args).fetchall()
    finally:
        c.close()


def fresh():
    d = tempfile.mkdtemp()
    td.EVENTS_DB = os.path.join(d, 'events.db')
    td.ESLOGGER_DB = os.path.join(d, 'eslogger.db')
    td.init_db()
    td.init_eslogger_db()


def ev(source, n=0, trace='trace-a', ty='EXEC'):
    return {'time': f'2026-12-14T10:00:{n % 60:02d}.000Z', 'type': ty, 'uid': 965,
            'binary': '/bin/sh', 'args': f'a{n}', 'policy': '', 'is_agent': True,
            'source': source, 'trace_id': trace}


def main():
    print('write routing')
    fresh()
    td.db_write_batch([ev('eslogger', 1), ev('claude-code', 2), ev('eslogger', 3, ty='FORK'),
                       ev('defenseclaw', 4)])
    check('eslogger rows go to eslogger.db, without a trace',
          q(td.ESLOGGER_DB, 'SELECT args, source, trace_id FROM events ORDER BY id')
          == [('a1', 'eslogger', None), ('a3', 'eslogger', None)])
    check('other sources stay in events.db with their trace',
          q(td.EVENTS_DB, 'SELECT args, trace_id FROM events ORDER BY id')
          == [('a2', 'trace-a'), ('a4', 'trace-a')])

    print('readers')
    check('query by source eslogger reads eslogger.db',
          [e['args'] for e in td.db_query_events(source='eslogger')] == ['a1', 'a3'])
    check('query by type within eslogger',
          [e['args'] for e in td.db_query_events(source='eslogger', event_type='FORK')] == ['a3'])
    check('query without a source leaves eslogger out',
          [e['args'] for e in td.db_query_events()] == ['a2', 'a4'])
    check('count covers both databases', td.db_count() == 4, str(td.db_count()))
    c = sqlite3.connect(td.EVENTS_DB)
    c.execute("UPDATE events SET created_at='2026-12-14 10:00:05' WHERE args='a2'")
    c.execute("UPDATE events SET created_at='2026-12-14 10:00:20' WHERE args='a4'")
    c.commit(); c.close()
    c = sqlite3.connect(td.ESLOGGER_DB)
    c.execute("UPDATE events SET created_at='2026-12-14 10:00:10' WHERE args='a1'")
    c.execute("UPDATE events SET created_at='2026-12-14 10:00:30' WHERE args='a3'")
    c.commit(); c.close()
    td.memory_buffer.clear()
    td.load_memory_buffer()
    check('memory buffer seeded from both, in stored order',
          [e['args'] for e in td.memory_buffer] == ['a2', 'a1', 'a4', 'a3'],
          str([e['args'] for e in td.memory_buffer]))
    check('Ring 3 sees eslogger events in the seeded buffer',
          sum(1 for e in td.memory_buffer if e['source'] == 'eslogger') == 2)

    print('migration of rows from before the split')
    fresh()
    c = sqlite3.connect(td.EVENTS_DB)
    for i in range(10):
        src = 'eslogger' if i % 3 else 'claude-code'
        c.execute(td._EVENT_INSERT_SQL, (f't{i}', 'EXEC', 965, 'b', f'r{i}', '', 1, src, 'trace-old'))
    c.commit(); c.close()
    es_ids = [r[0] for r in q(td.EVENTS_DB, "SELECT id FROM events WHERE source='eslogger' ORDER BY id")]
    moved = td.migrate_eslogger_rows()
    check('moves every eslogger row', moved == len(es_ids) == 6, f'{moved} {es_ids}')
    check('ids kept, traces dropped',
          q(td.ESLOGGER_DB, 'SELECT id, trace_id FROM events ORDER BY id') == [(i, None) for i in es_ids])
    check('events.db keeps only the other sources, traces intact',
          q(td.EVENTS_DB, 'SELECT source, trace_id FROM events') == [('claude-code', 'trace-old')] * 4)
    check('a second run is a no-op', td.migrate_eslogger_rows() == 0)
    td.db_write_batch([ev('eslogger', 50)])
    check('new eslogger rows sort after the moved ones',
          q(td.ESLOGGER_DB, 'SELECT MAX(id) FROM events')[0][0] > max(es_ids))

    print('interrupted migration (copied, not deleted)')
    fresh()
    c = sqlite3.connect(td.EVENTS_DB)
    for i in range(5):
        c.execute(td._EVENT_INSERT_SQL, (f't{i}', 'EXEC', 965, 'b', f'r{i}', '', 1, 'eslogger', None))
    c.commit()
    c.execute('ATTACH DATABASE ? AS es', (td.ESLOGGER_DB,))
    c.execute('INSERT INTO es.events (id, timestamp, type, uid, binary_name, args, policy, is_agent, '
              'source, created_at) SELECT id, timestamp, type, uid, binary_name, args, policy, '
              "is_agent, source, created_at FROM main.events WHERE id <= 3")
    c.commit(); c.close()
    check('completes without duplicates', td.migrate_eslogger_rows() == 5
          and q(td.ESLOGGER_DB, 'SELECT COUNT(*), COUNT(DISTINCT id) FROM events') == [(5, 5)])

    print('separate caps')
    fresh()
    td.db_write_batch([ev('eslogger', i) for i in range(3000)] + [ev('claude-code', i) for i in range(20)])
    first_es = q(td.ESLOGGER_DB, 'SELECT MIN(id) FROM events')[0][0]
    dropped = td.prune_events_db(td.ESLOGGER_DB, 1)
    check('over its cap, eslogger.db drops its oldest rows',
          dropped == 1000 and q(td.ESLOGGER_DB, 'SELECT COUNT(*), MIN(id) FROM events')
          == [(2000, first_es + 1000)], f'{dropped} {q(td.ESLOGGER_DB, "SELECT COUNT(*), MIN(id) FROM events")}')
    check('events.db under its cap is left alone',
          td.prune_events_db(td.EVENTS_DB, td.DB_MAX_BYTES) == 0
          and q(td.EVENTS_DB, 'SELECT COUNT(*) FROM events')[0][0] == 20)
    c = sqlite3.connect(td.ESLOGGER_DB)
    live = td._db_live_bytes(c); c.close()
    check('live size excludes freed pages', 0 < live <= os.path.getsize(td.ESLOGGER_DB), str(live))

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        sys.exit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
