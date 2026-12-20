#!/usr/bin/env python3
"""codegraph-pr-risk — a pull request's blast radius on the code graph.

Seeds are the innermost graph symbols overlapping the PR's changed hunks
(base-side lines; see codegraph_pr.py). The score is the summed betweenness
of every symbol that reaches a seed within MAX_DEPTH call hops, the measure
the edit-time blast-radius hook uses. A PR with no seed (only new or
unmapped files) is "unscored", which is not the same as a low score.

A scored PR is "above" when its score is at least the threshold and above
zero. The threshold is the 75th percentile (nearest rank) of the scored PRs
recorded in the last WINDOW_DAYS days, each re-scored against the current
graph, and is cached per graph build (metadata.extracted_at), so it moves
once a night. Below MIN_SAMPLES recorded PRs it is DEFAULT_THRESHOLD.

--record keeps the PR's seed ranges in events.db pr_risk so later graphs can
re-score it. Fail-open: an error prints {"status": "error", "above": false}.

Usage:
  codegraph-pr-risk.py --diff-file PATH [--pr N] [--record] [--markdown OUT]
  codegraph-pr-risk.py --import-diffs DIR   # backfill: DIR/<pr>.diff, DIR/<pr>.date
"""
import argparse
import datetime as dt
import json
import math
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import codegraph_pr as cp  # noqa: E402

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.realpath(__file__)))
from ac_host import HOST
CODEGRAPH_DB = os.environ.get('CODEGRAPH_DB', HOST['AC_GRAPH'] + '/codegraph.db')
EVENTS_DB = os.environ.get('EVENTS_DB', HOST['AC_DATA'] + '/events.db')
CACHE = os.environ.get('PR_RISK_CACHE', HOST['AC_DATA'] + '/pr-risk-threshold.json')
MAX_DEPTH = 3
HIGH_RISK_BETWEENNESS = 0.005
WINDOW_DAYS = 30
PERCENTILE = 75
MIN_SAMPLES = 20
DEFAULT_THRESHOLD = 0.118  # p75 of the 80 scored PRs opened 2026-12-02..14

# Dangerous-API category -> the CWE the Detector is focused on. Categories in
# the changed functions are preferred in this order; input_read only when
# nothing stronger is present.
CATEGORY_CWE = [('cmd_exec', 'CWE-78'), ('deserial', 'CWE-502'),
                ('buffer_ops', 'CWE-787'), ('alloc_free', 'CWE-416'),
                ('format', 'CWE-134'), ('path_ops', 'CWE-22'),
                ('input_read', 'CWE-20')]


def _graph(path):
    conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def graph_meta(conn):
    try:
        return {r[0]: r[1] for r in conn.execute('SELECT key, value FROM metadata')}
    except sqlite3.Error:
        return {}


def score_ranges(conn, parsed):
    """Blast radius for parsed ranges (codegraph_pr.parse_ranges output)."""
    seeds, modes = cp.seed_symbols(conn, parsed)
    out = {'seeds': len(seeds), 'files': modes,
           'unmapped_files': sorted(p for p, m in modes.items() if m == 'unmapped')}
    if not seeds:
        out.update(status='unscored', score=0.0, callers=0, high_risk=0)
        return out
    callers = cp.neighbours(conn, seeds, MAX_DEPTH, 'callers', cap=10 ** 7)
    bet = {}
    ids = list(callers)
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        ph = ','.join('?' * len(chunk))
        for r in conn.execute(f'SELECT id, betweenness FROM symbols WHERE id IN ({ph})', chunk):
            bet[r[0]] = r[1] or 0.0
    out.update(status='scored', score=round(sum(bet.values()), 4), callers=len(callers),
               high_risk=sum(1 for b in bet.values() if b >= HIGH_RISK_BETWEENNESS))
    out['_seed_ids'], out['_callers'] = seeds, callers
    return out


def detail(conn, res):
    """Direct callers, subsystems and dangerous-API categories for the review."""
    seeds, callers = res.pop('_seed_ids', set()), res.pop('_callers', {})
    if not seeds:
        return res
    sp = ','.join('?' * len(seeds))
    seed_files = {r[0] for r in conn.execute(
        f'SELECT DISTINCT file_path FROM symbols WHERE id IN ({sp})', list(seeds))}
    direct = [s for s, d in callers.items() if d == 1]
    rows = []
    for i in range(0, len(direct), 500):
        chunk = direct[i:i + 500]
        ph = ','.join('?' * len(chunk))
        rows += conn.execute(
            f'SELECT qualified_name, file_path, betweenness FROM symbols WHERE id IN ({ph})',
            chunk).fetchall()
    rows = [r for r in rows if r['file_path'] not in seed_files]
    rows.sort(key=lambda r: -(r['betweenness'] or 0))
    res['direct_callers'] = [{'symbol': r['qualified_name'], 'file': r['file_path'],
                              'betweenness': round(r['betweenness'] or 0, 4)} for r in rows[:6]]
    res['direct_caller_count'] = len(direct)
    labels = {}
    reach = list(seeds) + list(callers)
    for i in range(0, len(reach), 500):
        chunk = reach[i:i + 500]
        ph = ','.join('?' * len(chunk))
        for (lab,) in conn.execute(
                f'SELECT community_label FROM symbols WHERE id IN ({ph}) '
                f'AND community_label IS NOT NULL', chunk):
            labels[lab] = labels.get(lab, 0) + 1
    res['subsystems'] = [{'label': k, 'symbols': v}
                         for k, v in sorted(labels.items(), key=lambda kv: -kv[1])[:5]]
    try:
        cats = dict(conn.execute(
            f'SELECT category, COUNT(*) FROM call_tags WHERE symbol_id IN ({sp}) GROUP BY category',
            list(seeds)).fetchall())
    except sqlite3.Error:
        cats = {}
    res['categories'] = cats
    res['inferred_cwe'] = next((cwe for cat, cwe in CATEGORY_CWE if cats.get(cat)), '')
    return res


# --------------------------------------------------------------------------
# History and threshold
# --------------------------------------------------------------------------

def _events(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.execute('PRAGMA busy_timeout=10000')
    conn.execute('CREATE TABLE IF NOT EXISTS pr_risk ('
                 'pr_number INTEGER PRIMARY KEY, ranges_json TEXT NOT NULL, '
                 'status TEXT, score REAL, recorded_at TEXT NOT NULL, graph_extracted_at TEXT)')
    return conn


def record(events_path, pr, parsed, res, meta, when=None):
    conn = _events(events_path)
    try:
        conn.execute(
            'INSERT OR REPLACE INTO pr_risk VALUES (?, ?, ?, ?, ?, ?)',
            (int(pr), json.dumps(parsed), res['status'], res.get('score'),
             when or dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
             meta.get('extracted_at')))
        conn.commit()
    finally:
        conn.close()


def nearest_rank(values, pct):
    vals = sorted(values)
    return vals[max(0, math.ceil(pct / 100 * len(vals)) - 1)]


def threshold(gconn, events_path, cache_path, meta):
    """(threshold, basis) for the current graph; see the module docstring."""
    extracted = meta.get('extracted_at', '')
    try:
        with open(cache_path) as f:
            c = json.load(f)
        if c.get('extracted_at') == extracted and extracted:
            return c['threshold'], c['basis']
    except (OSError, ValueError, KeyError):
        pass
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=WINDOW_DAYS)).strftime('%Y-%m-%dT%H:%M:%SZ')
    scores = []
    if os.path.exists(events_path):
        conn = _events(events_path)
        try:
            rows = conn.execute('SELECT ranges_json FROM pr_risk WHERE recorded_at >= ?', (since,)).fetchall()
        finally:
            conn.close()
        for (rj,) in rows:
            try:
                r = score_ranges(gconn, json.loads(rj))
            except (ValueError, KeyError, sqlite3.Error):
                continue
            if r['status'] == 'scored':
                scores.append(r['score'])
    if len(scores) >= MIN_SAMPLES:
        thr = nearest_rank(scores, PERCENTILE)
        basis = f'p{PERCENTILE} of {len(scores)} scored PRs from the last {WINDOW_DAYS} days'
    else:
        thr = DEFAULT_THRESHOLD
        basis = f'default ({len(scores)} scored PRs recorded, fewer than {MIN_SAMPLES})'
    try:
        tmp = cache_path + '.tmp'
        with open(tmp, 'w') as f:
            json.dump({'extracted_at': extracted, 'threshold': thr, 'basis': basis}, f)
        os.replace(tmp, cache_path)
    except OSError:
        pass
    return thr, basis


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def markdown(res):
    """Prompt block for the review: full section when above, a warning when
    unscored, nothing when scored below the threshold."""
    sha = (res.get('graph', {}).get('head_sha') or '')[:7]
    if res['status'] != 'scored':
        why = res.get('error') or ('only new or unmapped files: ' + ', '.join(res.get('unmapped_files', [])[:5]))
        return (f'**Blast radius: not computed** ({why}). Treat this change\'s reach as unknown, '
                'not as low; you do not need a Blast radius section.')
    if not res['above']:
        return ''
    o = [f"**Blast radius: top quartile.** Score {res['score']:.3f} ≥ threshold {res['threshold']:.3f} "
         f"({res['threshold_basis']}; graph of main @{sha}). The changed code is reached by "
         f"{res['callers']:,} functions within {MAX_DEPTH} calls, {res['high_risk']} of them highly central; "
         f"{res.get('direct_caller_count', 0)} call it directly.", '']
    if res.get('subsystems'):
        o.append('Subsystems reached: ' + ', '.join(f"{s['label']} ({s['symbols']})" for s in res['subsystems']) + '.')
    if res.get('direct_callers'):
        o.append('Most central direct callers outside the changed files:')
        o += [f"- `{c['symbol']}` — `{c['file']}` (betweenness {c['betweenness']})" for c in res['direct_callers']]
    if res.get('categories'):
        o.append('Dangerous-API sites in the changed functions: '
                 + ', '.join(f'{k} ×{v}' for k, v in sorted(res['categories'].items())) + '.')
    o += ['', 'In the review body, add a **Blast radius** section after Scope: the subsystems above, '
          'the direct callers you checked against the change and what you found, and any caller the '
          'change could break. Caller lists come from the graph of main, so a caller the PR itself '
          'adds or removes is not shown.']
    return '\n'.join(o)


def run(diff_text, pr=None, do_record=False, db=CODEGRAPH_DB, events=EVENTS_DB, cache=CACHE):
    parsed = cp.parse_ranges(diff_text)
    gconn = _graph(db)
    try:
        meta = graph_meta(gconn)
        res = detail(gconn, score_ranges(gconn, parsed))
        res['graph'] = {'extracted_at': meta.get('extracted_at'), 'head_sha': meta.get('src_head_sha')}
        thr, basis = threshold(gconn, events, cache, meta)
    finally:
        gconn.close()
    res['threshold'], res['threshold_basis'] = thr, basis
    res['above'] = res['status'] == 'scored' and res['score'] > 0 and res['score'] >= thr
    if do_record and pr:
        record(events, pr, parsed, res, meta)
    return res


def import_diffs(directory, db=CODEGRAPH_DB, events=EVENTS_DB):
    gconn = _graph(db)
    n = 0
    try:
        meta = graph_meta(gconn)
        for name in sorted(os.listdir(directory)):
            if not name.endswith('.diff'):
                continue
            pr = name[:-5]
            with open(os.path.join(directory, name), errors='replace') as f:
                parsed = cp.parse_ranges(f.read())
            when = None
            date_path = os.path.join(directory, pr + '.date')
            if os.path.exists(date_path):
                with open(date_path) as f:
                    when = f.read().strip()
            res = score_ranges(gconn, parsed)
            record(events, pr, parsed, res, meta, when)
            n += 1
    finally:
        gconn.close()
    return n


def main():
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument('--diff-file')
    src.add_argument('--import-diffs')
    ap.add_argument('--pr')
    ap.add_argument('--record', action='store_true')
    ap.add_argument('--markdown', help='Write the review prompt block to this file.')
    ap.add_argument('--db', default=CODEGRAPH_DB)
    ap.add_argument('--events-db', default=EVENTS_DB)
    ap.add_argument('--cache', default=CACHE)
    a = ap.parse_args()
    if a.import_diffs:
        print(json.dumps({'imported': import_diffs(a.import_diffs, a.db, a.events_db)}))
        return 0
    try:
        with open(a.diff_file, errors='replace') as f:
            diff = f.read()
        res = run(diff, a.pr, a.record, a.db, a.events_db, a.cache)
    except Exception as e:  # fail-open: scoring must never block a review
        res = {'status': 'error', 'error': f'{type(e).__name__}: {e}', 'above': False,
               'score': 0.0, 'threshold': None, 'threshold_basis': ''}
    if a.markdown:
        try:
            with open(a.markdown, 'w') as f:
                f.write(markdown(res))
        except OSError:
            pass
    print(json.dumps(res))
    return 0


if __name__ == '__main__':
    sys.exit(main())
