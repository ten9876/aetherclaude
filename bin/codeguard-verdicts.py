#!/usr/bin/env python3
"""Per-finding verdicts on CodeGuard findings, for measuring rule precision.

PR review hands the reviewer each CodeGuard finding under a harness-issued ID
(CG1, CG2, ...). The reviewer, using the security-audit subagent's triage when
it ran, ends its final message with a fenced block:

    ```codeguard-verdicts
    [{"id": "CG1", "verdict": "false-positive", "reason": "backtick in a comment"}]
    ```

`harvest` reads that block from the review log and records one row per
finding in events.db `codeguard_verdicts`. Only IDs this run issued and the
three verdicts below are accepted; anything else is dropped. The rows measure
how often each rule holds up. They are a measurement only: verdicts are
model output and PR text can sway them, so nothing here changes which rules
run.

Usage:
  codeguard-verdicts.py prompt  --findings FILE --map OUT
  codeguard-verdicts.py harvest --map FILE --log FILE --source pr --ref N [--db PATH]

Fail-open: every error prints a message to stderr and exits 0.
"""
import argparse
import json
import os
import re
import sqlite3
import sys

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.realpath(__file__)))
from ac_host import HOST
DEFAULT_DB = os.environ.get('CODEGUARD_EVENTS_DB', HOST['AC_DATA'] + '/events.db')
VERDICTS = ('confirmed', 'needs-human', 'false-positive')
MAX_FINDINGS = 40
_BLOCK = re.compile(r'```codeguard-verdicts[ \t]*\n(.*?)```', re.S)


def issue_ids(findings):
    """{id: finding summary} for up to MAX_FINDINGS findings, in order."""
    out = {}
    for i, f in enumerate(findings[:MAX_FINDINGS], 1):
        out[f'CG{i}'] = {
            'rule': str(f.get('id', '')),
            'severity': str(f.get('severity', '')),
            'file': str(f.get('file', '')),
            'line': f.get('line_number') if isinstance(f.get('line_number'), int) else None,
            'title': str(f.get('title', '')),
        }
    return out


def prompt_lines(ids):
    lines = []
    for fid, f in ids.items():
        where = f"`{f['file']}`" + (f" line {f['line']}" if f['line'] else '')
        lines.append(f"- `{fid}` [{f['severity']}] {f['rule']} — {f['title']} in {where}")
    return '\n'.join(lines)


def parse_verdicts(text, ids):
    """Validated verdicts from the last codeguard-verdicts block in text:
    [(id, verdict, reason)], one per issued ID at most."""
    blocks = _BLOCK.findall(text or '')
    if not blocks:
        return []
    try:
        items = json.loads(blocks[-1])
    except ValueError:
        return []
    if isinstance(items, dict):
        items = [items]
    out, seen = [], set()
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict):
            continue
        fid, verdict = str(it.get('id', '')).strip(), str(it.get('verdict', '')).strip().lower()
        if fid not in ids or fid in seen or verdict not in VERDICTS:
            continue
        seen.add(fid)
        reason = ' '.join(str(it.get('reason', '')).split())[:300]
        out.append((fid, verdict, reason))
    return out


def record(db_path, source, ref, ids, verdicts):
    conn = sqlite3.connect(db_path, timeout=30)
    try:
        conn.execute('''CREATE TABLE IF NOT EXISTS codeguard_verdicts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            source TEXT, ref TEXT, finding_id TEXT, rule_id TEXT, severity TEXT,
            file_path TEXT, line INTEGER, verdict TEXT, reason TEXT)''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_cgv_rule ON codeguard_verdicts(rule_id)')
        for fid, verdict, reason in verdicts:
            f = ids[fid]
            conn.execute(
                'INSERT INTO codeguard_verdicts (source, ref, finding_id, rule_id, severity, '
                'file_path, line, verdict, reason) VALUES (?,?,?,?,?,?,?,?,?)',
                (source, ref, fid, f['rule'], f['severity'], f['file'], f['line'], verdict, reason))
        conn.commit()
    finally:
        conn.close()


def cmd_prompt(a):
    with open(a.findings) as fh:
        findings = (json.load(fh) or {}).get('findings') or []
    ids = issue_ids(findings)
    with open(a.map, 'w') as fh:
        json.dump(ids, fh)
    print(prompt_lines(ids))


def cmd_harvest(a):
    with open(a.map) as fh:
        ids = json.load(fh)
    if not ids:
        return
    with open(a.log, errors='replace') as fh:
        verdicts = parse_verdicts(fh.read(), ids)
    if verdicts:
        record(a.db, a.source, a.ref, ids, verdicts)
    counts = {v: sum(1 for _, x, _ in verdicts if x == v) for v in VERDICTS}
    print(json.dumps({'issued': len(ids), 'recorded': len(verdicts), **counts}))


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('prompt')
    p.add_argument('--findings', required=True)
    p.add_argument('--map', required=True)
    h = sub.add_parser('harvest')
    h.add_argument('--map', required=True)
    h.add_argument('--log', required=True)
    h.add_argument('--source', default='pr')
    h.add_argument('--ref', default='')
    h.add_argument('--db', default=DEFAULT_DB)
    a = ap.parse_args(argv)
    try:
        cmd_prompt(a) if a.cmd == 'prompt' else cmd_harvest(a)
    except Exception as e:   # fail-open: never break a review
        print(f'codeguard-verdicts: {type(e).__name__}: {e}', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
