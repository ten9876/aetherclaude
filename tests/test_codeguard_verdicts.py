"""Unit tests for bin/codeguard-verdicts.py.

Run: python3 tests/test_codeguard_verdicts.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: only verdicts for IDs the harness issued, with one
of the three allowed verdicts, are recorded, one per ID, from the last
codeguard-verdicts block in the log.
"""
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    'codeguard_verdicts', os.path.join(_HERE, '..', 'bin', 'codeguard-verdicts.py'))
cv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cv)

_FAILED = []


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


FINDINGS = [
    {'id': 'CG-CRED-002', 'severity': 'HIGH', 'file': 'src/a.cpp', 'line_number': 7, 'title': 'AWS key'},
    {'id': 'CG-EXEC-001', 'severity': 'CRITICAL', 'file': 'src/b.cpp', 'line_number': 9, 'title': 'exec'},
    {'id': 'CG-SQL-001', 'severity': 'HIGH', 'file': 'src/c.cpp', 'title': 'sql'},
]


def main():
    print('codeguard verdicts')
    ids = cv.issue_ids(FINDINGS)
    check('IDs issued in order', list(ids) == ['CG1', 'CG2', 'CG3'] and ids['CG2']['rule'] == 'CG-EXEC-001')
    check('missing line stays None', ids['CG3']['line'] is None)
    lines = cv.prompt_lines(ids)
    check('prompt lists each ID with file and line',
          '`CG1` [HIGH] CG-CRED-002' in lines and 'line 7' in lines and '`src/c.cpp`' in lines, lines)
    check('cap at MAX_FINDINGS', len(cv.issue_ids([FINDINGS[0]] * 50)) == cv.MAX_FINDINGS)

    log = '''Posted the review.
```codeguard-verdicts
[{"id": "CG1", "verdict": "confirmed", "reason": "old"}]
```
later text
```codeguard-verdicts
[{"id": "CG1", "verdict": "False-Positive", "reason": "example key in a test\\nfixture"},
 {"id": "CG2", "verdict": "needs-human", "reason": "depends on caller"},
 {"id": "CG2", "verdict": "confirmed", "reason": "duplicate"},
 {"id": "CG9", "verdict": "confirmed", "reason": "not issued"},
 {"id": "CG3", "verdict": "probably fine", "reason": "bad enum"},
 "junk"]
```'''
    v = cv.parse_verdicts(log, ids)
    check('last block wins; enum normalised; unissued, bad enum and duplicates dropped',
          v == [('CG1', 'false-positive', 'example key in a test fixture'),
                ('CG2', 'needs-human', 'depends on caller')], str(v))
    check('no block -> nothing', cv.parse_verdicts('no block here', ids) == [])
    check('invalid JSON -> nothing', cv.parse_verdicts('```codeguard-verdicts\n[nope\n```', ids) == [])
    check('single object accepted',
          cv.parse_verdicts('```codeguard-verdicts\n{"id":"CG3","verdict":"confirmed"}\n```', ids)
          == [('CG3', 'confirmed', '')])

    d = tempfile.mkdtemp()
    db, mp, lg = os.path.join(d, 'ev.db'), os.path.join(d, 'map.json'), os.path.join(d, 'review.log')
    with open(mp, 'w') as fh:
        json.dump(ids, fh)
    with open(lg, 'w') as fh:
        fh.write(log)
    cv.main(['harvest', '--map', mp, '--log', lg, '--source', 'pr', '--ref', '7600', '--db', db])
    rows = sqlite3.connect(db).execute(
        'SELECT ref, finding_id, rule_id, file_path, line, verdict FROM codeguard_verdicts ORDER BY id').fetchall()
    check('rows recorded with the issued finding details',
          rows == [('7600', 'CG1', 'CG-CRED-002', 'src/a.cpp', 7, 'false-positive'),
                   ('7600', 'CG2', 'CG-EXEC-001', 'src/b.cpp', 9, 'needs-human')], str(rows))
    check('harvest never raises on a missing log',
          cv.main(['harvest', '--map', mp, '--log', os.path.join(d, 'none.log'), '--db', db]) == 0)

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        sys.exit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
