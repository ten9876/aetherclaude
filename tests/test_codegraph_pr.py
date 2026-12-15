"""Unit tests for the PR side of the code graph: bin/codegraph_pr.py,
bin/codegraph-pr-risk.py, codegraph-cartographer.py --pr-candidates and the
Detector's inferred-CWE mode.

Run: python3 tests/test_codegraph_pr.py
Exits non-zero on any failure with a one-line summary per case.

The invariants under test: a hunk seeds the method git names in its header
or the innermost symbol overlapping it, and nothing when the graph cannot
place it; the score sums the betweenness of callers within three hops; a PR
is above only when scored, above zero and at or over the 75th percentile
(nearest rank) of the last 30 days, re-scored per graph build; the
Detector seed lists dangerous sites by their function's relation to the
change; and a CWE the harness inferred never yields a 'vulnerable' verdict.
"""
import datetime as dt
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, '..', 'bin')
sys.path.insert(0, BIN)
import codegraph_pr as cp  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(BIN, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


risk = load('pr_risk', 'codegraph-pr-risk.py')
carto = load('cartographer', 'codegraph-cartographer.py')
det = load('antares_detector', 'antares-detector.py')

_FAILED = []


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


# id, qualified name, kind, file, line, end, betweenness, community
SYMBOLS = [
    (1, 'AetherSDR::Parser', 'class', 'src/core/Parser.h', 10, 60, 0.0, 'core'),
    (2, 'AetherSDR::Parser::parse', 'method', 'src/core/Parser.h', 20, 20, 0.0, 'core'),
    (3, 'AetherSDR::Parser::reset', 'method', 'src/core/Parser.h', 22, 22, 0.0, 'core'),
    (4, 'AetherSDR::Radio::onData', 'method', 'src/models/Radio.h', 30, 30, 0.01, 'models'),
    (5, 'AetherSDR::MainWindow::wire', 'method', 'src/gui/MainWindow.h', 40, 40, 0.02, 'gui'),
    (6, 'AetherSDR::App::run', 'method', 'src/App.h', 5, 5, 0.003, 'gui'),
    (7, 'AetherSDR::Top::main', 'method', 'src/Top.h', 1, 1, 0.5, 'gui'),
    (8, 'helper', 'function', 'src/core/Parser.cpp', 5, 15, 0.0, 'core'),
    (9, 'AetherSDR::Parser::load', 'method', 'src/core/Parser.h', 24, 24, 0.001, 'core'),
]
# caller -> callee
CALLS = [(4, 2), (5, 4), (6, 5), (7, 6), (2, 9)]
TAGS = [(2, 'src/core/Parser.cpp', 42, 'memcpy', 'buffer_ops'),
        (2, 'src/core/Parser.cpp', 44, 'QIODevice::readAll', 'input_read'),
        (4, 'src/models/Radio.cpp', 12, 'QProcess::start', 'cmd_exec'),
        (9, 'src/core/Parser.cpp', 80, 'QJsonDocument::fromJson', 'deserial')]


def make_graph(path, extracted='G1'):
    c = sqlite3.connect(path)
    c.executescript('''
        CREATE TABLE symbols (id INTEGER PRIMARY KEY, name TEXT, qualified_name TEXT UNIQUE,
            kind TEXT, file_path TEXT, line_number INTEGER, end_line INTEGER,
            community_label TEXT, betweenness REAL DEFAULT 0);
        CREATE TABLE edges (id INTEGER PRIMARY KEY, src_id INTEGER, dst_id INTEGER, kind TEXT);
        CREATE TABLE call_tags (id INTEGER PRIMARY KEY, symbol_id INTEGER, file_path TEXT,
            line_number INTEGER, api_name TEXT, category TEXT);
        CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT);''')
    for sid, qn, kind, fp, lo, hi, bet, com in SYMBOLS:
        c.execute('INSERT INTO symbols VALUES (?,?,?,?,?,?,?,?,?)',
                  (sid, qn.rsplit('::', 1)[-1], qn, kind, fp, lo, hi, com, bet))
    for a, b in CALLS:
        c.execute('INSERT INTO edges (src_id, dst_id, kind) VALUES (?,?,?)', (a, b, 'calls'))
    for t in TAGS:
        c.execute('INSERT INTO call_tags (symbol_id, file_path, line_number, api_name, category) '
                  'VALUES (?,?,?,?,?)', t)
    c.executemany('INSERT INTO metadata VALUES (?,?)',
                  [('extracted_at', extracted), ('src_head_sha', 'abc1234def5678')])
    c.commit()
    c.close()


def diff(path, hunk, body, new=False):
    old = '/dev/null' if new else f'a/{path}'
    return (f'diff --git a/{path} b/{path}\n--- {old}\n+++ b/{path}\n{hunk}\n' + body)


PARSE = diff('src/core/Parser.cpp', '@@ -40,0 +41,2 @@ void Parser::parse(const QByteArray& data)',
             '+    if (data.isEmpty())\n+        return;\n')
HELPER = diff('src/core/Parser.cpp', '@@ -8 +8 @@ static int helper()', '-    return 1;\n+    return 2;\n')
INCLUDE = diff('src/core/Parser.h', '@@ -2,0 +3 @@', '+#include <QTimer>\n')
MEMBER = diff('src/core/Parser.h', '@@ -30,0 +31 @@ class Parser : public QObject', '+    int m_count = 0;\n')
SIBLING = diff('src/models/Radio.cpp', '@@ -12 +12 @@', '-    a();\n+    b();\n')
NEWFILE = diff('src/core/New.cpp', '@@ -0,0 +1 @@', '+int x;\n', new=True)


def main():
    d = tempfile.mkdtemp()
    gpath = os.path.join(d, 'codegraph.db')
    make_graph(gpath)
    g = risk._graph(gpath)

    print('diff parsing')
    p = cp.parse_ranges(PARSE)
    check('an insertion marks the base line it follows', p['ranges'] == {'src/core/Parser.cpp': [(40, 40)]},
          str(p['ranges']))
    check('the hunk header names the enclosing method', p['contexts'] == {'src/core/Parser.cpp': ['Parser::parse']},
          str(p['contexts']))
    ctx = cp.parse_ranges(diff('src/a.cpp', '@@ -10,5 +10,5 @@ int f()',
                               ' a\n b\n-c\n+C\n d\n e\n'))
    check('context lines are skipped', ctx['ranges'] == {'src/a.cpp': [(12, 12)]}, str(ctx['ranges']))
    check('a new file is listed, not ranged', cp.parse_ranges(NEWFILE) == {
        'ranges': {}, 'contexts': {}, 'new_files': ['src/core/New.cpp']})
    check('files outside src/ are ignored',
          cp.parse_ranges(diff('tests/t.cpp', '@@ -1 +1 @@', '-a\n+b\n'))['ranges'] == {})

    print('seeding')
    seeds, modes = cp.seed_symbols(g, cp.parse_ranges(PARSE))
    check('a .cpp method body seeds the method declared in the header',
          seeds == {2} and modes == {'src/core/Parser.cpp': 'symbols'}, f'{seeds} {modes}')
    seeds, _ = cp.seed_symbols(g, cp.parse_ranges(HELPER))
    check('a free function is seeded by its span', seeds == {8}, str(seeds))
    seeds, modes = cp.seed_symbols(g, cp.parse_ranges(INCLUDE))
    check('a hunk the graph cannot place seeds nothing',
          seeds == set() and modes == {'src/core/Parser.h': 'outside'}, f'{seeds} {modes}')
    seeds, _ = cp.seed_symbols(g, cp.parse_ranges(MEMBER))
    check('a class-body hunk seeds the class, not its methods', seeds == {1}, str(seeds))
    seeds, modes = cp.seed_symbols(g, cp.parse_ranges(SIBLING))
    check('a file without symbols falls back to its same-stem header',
          seeds == {4} and modes == {'src/models/Radio.cpp': 'sibling'}, f'{seeds} {modes}')

    print('score')
    r = risk.detail(g, risk.score_ranges(g, cp.parse_ranges(PARSE)))
    check('score sums the betweenness of callers within 3 hops',
          r['status'] == 'scored' and abs(r['score'] - 0.033) < 1e-9 and r['callers'] == 3, str(r))
    check('high-risk callers are counted', r['high_risk'] == 2, str(r['high_risk']))
    check('direct callers outside the changed files are listed',
          [c['symbol'] for c in r['direct_callers']] == ['AetherSDR::Radio::onData'], str(r['direct_callers']))
    check('a strong category beats input_read for the inferred CWE', r['inferred_cwe'] == 'CWE-787',
          r['inferred_cwe'])
    u = risk.score_ranges(g, cp.parse_ranges(INCLUDE + NEWFILE))
    check('a PR with no seed is unscored', u['status'] == 'unscored'
          and u['unmapped_files'] == ['src/core/New.cpp'], str(u))

    print('threshold')
    events, cache = os.path.join(d, 'events.db'), os.path.join(d, 'cache.json')
    now = dt.datetime.now(dt.timezone.utc)
    stamp = lambda days: (now - dt.timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ')
    res = risk.run(PARSE, db=gpath, events=events, cache=cache)
    check('fewer than MIN_SAMPLES recorded PRs: the default', res['threshold'] == risk.DEFAULT_THRESHOLD
          and res['threshold_basis'].startswith('default'), str(res['threshold_basis']))
    check('a score below the default is not above', res['above'] is False)
    os.remove(cache)
    for i in range(15):
        risk.record(events, 100 + i, cp.parse_ranges(HELPER), {'status': 'scored', 'score': 0.0}, {}, stamp(1))
    for i in range(5):
        risk.record(events, 200 + i, cp.parse_ranges(PARSE), {'status': 'scored', 'score': 0.0}, {}, stamp(2))
    risk.record(events, 300, cp.parse_ranges(PARSE), {'status': 'scored', 'score': 0.0}, {}, stamp(40))
    risk.record(events, 301, cp.parse_ranges(INCLUDE), {'status': 'unscored', 'score': 0.0}, {}, stamp(1))
    res = risk.run(PARSE, db=gpath, events=events, cache=cache)
    check('p75 nearest rank over re-scored PRs in the window (15 zeros, 5 × 0.033 → 0)',
          res['threshold'] == 0.0 and 'of 20 scored PRs' in res['threshold_basis'], str(res['threshold_basis']))
    check('at or over the threshold and above zero is above', res['above'] is True)
    check('a zero score is never above', risk.run(HELPER, db=gpath, events=events, cache=cache)['above'] is False)
    for i in range(4):
        risk.record(events, 400 + i, cp.parse_ranges(PARSE), {'status': 'scored', 'score': 0.0}, {}, stamp(3))
    res = risk.run(PARSE, db=gpath, events=events, cache=cache)
    check('the threshold is cached per graph build', res['threshold'] == 0.0, str(res['threshold']))
    make_graph(os.path.join(d, 'g2.db'), extracted='G2')
    res = risk.run(PARSE, db=os.path.join(d, 'g2.db'), events=events, cache=cache)
    check('a new graph build re-scores (24 PRs: 15 zeros, 9 × 0.033 → 0.033)',
          abs(res['threshold'] - 0.033) < 1e-9 and 'of 24 scored PRs' in res['threshold_basis'],
          f"{res['threshold']} {res['threshold_basis']}")

    print('record and backfill')
    risk.run(PARSE, pr=7000, do_record=True, db=gpath, events=events, cache=cache)
    row = sqlite3.connect(events).execute(
        'SELECT status, score, graph_extracted_at FROM pr_risk WHERE pr_number=7000').fetchone()
    check('--record keeps status, score and graph build', row[0] == 'scored'
          and abs(row[1] - 0.033) < 1e-9 and row[2] == 'G1', str(row))
    bf = os.path.join(d, 'backfill')
    os.makedirs(bf)
    for n, text in (('8001', PARSE), ('8002', HELPER)):
        with open(os.path.join(bf, n + '.diff'), 'w') as f:
            f.write(text)
    with open(os.path.join(bf, '8001.date'), 'w') as f:
        f.write('2026-12-03T10:00:00Z')
    check('backfill imports every diff', risk.import_diffs(bf, gpath, events) == 2)
    check('backfill dates rows by PR creation', sqlite3.connect(events).execute(
        'SELECT recorded_at FROM pr_risk WHERE pr_number=8001').fetchone()[0] == '2026-12-03T10:00:00Z')

    print('review block')
    res = risk.run(PARSE, db=gpath, events=events, cache=cache)
    md = risk.markdown(dict(res, above=True))
    check('above: the full section with callers and the instruction',
          md.startswith('**Blast radius: top quartile.**') and 'Radio::onData' in md
          and 'add a **Blast radius** section' in md, md[:200])
    check('scored below: no block', risk.markdown(dict(res, above=False)) == '')
    nb = risk.markdown(risk.score_ranges(g, cp.parse_ranges(NEWFILE)))
    check('unscored: says not computed, not low', nb.startswith('**Blast radius: not computed**')
          and 'not as low' in nb, nb)

    print('Detector seed (cartographer --pr-candidates)')
    cg = carto._ro(gpath)
    cands = carto.pr_candidates(cg, cp.parse_ranges(PARSE))
    rel = {c['file']: c['relation'] for c in cands}
    check('sites in the changed function and its callers are listed by relation',
          rel == {'src/core/Parser.cpp': 'changed', 'src/models/Radio.cpp': 'caller'}, str(rel))
    only = carto.pr_candidates(cg, cp.parse_ranges(PARSE), 'CWE-78')
    check('a CWE keeps only the categories it implicates', [c['file'] for c in only] == ['src/models/Radio.cpp'],
          str(only))
    text = carto.render_pr_candidates(cands, 'abc1234def5678', 'CWE-787')
    check('rendered seed names the focus and groups by relation',
          'focus CWE-787' in text and '## In the functions this PR changes' in text
          and '## Calls into the change' in text and len(text) <= carto.PR_MAX_CHARS, text)
    check('no seed symbols: no candidates', carto.pr_candidates(cg, cp.parse_ranges(INCLUDE)) == [])

    print('Detector: inferred CWE')
    repo = tempfile.mkdtemp()
    os.makedirs(os.path.join(repo, 'src'))
    with open(os.path.join(repo, 'src', 'a.cpp'), 'w') as f:
        f.write('void f(char *d, const char *s, int n) { memcpy(d, s, n); }\n')
    submit = ('<tool_call>\n' + json.dumps({'name': 'submit_vulnerable_files',
                                            'arguments': {'ranked_files': ['src/a.cpp']}}) + '\n</tool_call>')
    prompts = []

    def fake(prompt, timeout=None):
        prompts.append(prompt)
        return submit
    real_gen, real_slice = det.generate, det.cartographer_slice
    det.generate, det.cartographer_slice = fake, (lambda cwe: 'REPO-WIDE SLICE')
    try:
        inf = det.localize(repo, 'CWE-787', 'PR text', 15, 'PR SEED TEXT', 'inferred', 'legacy')
        named = det.localize(repo, 'CWE-787', 'PR text', 15, prompt='legacy')
    finally:
        det.generate, det.cartographer_slice = real_gen, real_slice
    check('an inferred CWE keeps the verdict localized', inf['verdict'] == 'localized'
          and inf['cwe_source'] == 'inferred', str({k: inf.get(k) for k in ('verdict', 'cwe_source')}))
    check('a named CWE still yields vulnerable', named['verdict'] == 'vulnerable', named['verdict'])
    check('legacy prompt: the overlay replaces the repo-wide slice', 'PR SEED TEXT' in prompts[0]
          and 'REPO-WIDE SLICE' not in prompts[0] and 'REPO-WIDE SLICE' in prompts[-1])

    print('Detector: model card prompt')
    msgs = det.build_messages('CWE-787', 'PR text', 'MAP', 15, 'card')
    check('the system prompt is the card text', msgs[0]['content'] == det.CARD_SYSTEM_PROMPT)
    check('the user message is the CWE description alone',
          msgs[1]['content'].startswith('Vulnerability to locate:\nCWE-787: Out-of-bounds Write. The product writes data')
          and 'PR text' not in msgs[1]['content'] and 'MAP' not in msgs[1]['content'], msgs[1]['content'][:120])
    calls = []

    def script(replies):
        def gen(prompt, timeout=None):
            calls.append(prompt)
            return replies.pop(0) if replies else submit
        return gen
    tc = lambda name, **a: '<tool_call>\n' + json.dumps({'name': name, 'arguments': a}) + '\n</tool_call>'
    real_gen = det.generate
    det.generate = script([])
    try:
        sk = det.localize(repo, '', 'PR text', 15)
    finally:
        det.generate = real_gen
    check('card prompt without a CWE: skipped, model not called', sk['verdict'] == 'skipped' and not calls,
          str(sk.get('verdict')))
    det.generate = script([tc('terminal', command='cat /workspace/repo/src/a.cpp'),
                           tc('terminal', command='pwd'),
                           tc('submit_vulnerable_files', ranked_files=['/workspace/repo/src/a.cpp'])])
    try:
        res = det.localize(repo, 'CWE-787', '', 15)
    finally:
        det.generate = real_gen
    outs = [t.get('response', '') for t in res['transcript']]
    check('a /workspace/repo path runs against the snapshot', 'memcpy' in outs[0], outs[0][:80])
    check('outputs show /workspace/repo, not the snapshot path', outs[1].strip() == '/workspace/repo', outs[1])
    check('a /workspace/repo submission maps to a repo path',
          res['candidates'] == ['src/a.cpp'] and res['verdict'] == 'vulnerable', str(res.get('candidates')))

    print('Detector: card-mode shell habits')
    norm = det.normalize_card_command
    for raw, want in (('grep -RIn "free(" src || true', 'grep -RIn "free(" src'),
                      ('grep -rn foo . 2>/dev/null || :', 'grep -rn foo .'),
                      ('cd . && grep -rn foo src ; true', 'grep -rn foo src'),
                      ('cd /workspace/repo && ls src', 'ls src'),
                      ('grep -RIn "free(" src --exclude-dir=tests || true,', 'grep -RIn "free(" src --exclude-dir=tests'),
                      ('grep -rn foo src 2>&1 | head -5', 'grep -rn foo src | head -5'),
                      ('grep -rn foo src || rm -rf src', 'grep -rn foo src || rm -rf src')):
        check(f'normalized: {raw!r}', norm(raw) == want, repr(norm(raw)))
    rc, out = det.run_command_ex(norm(det.map_card_paths('grep -rn memcpy /workspace/repo/src || true')), repo)
    check('a normalized `|| true` grep runs', rc == 0 and 'memcpy' in out, f'{rc} {out[:80]}')
    rc, out = det.run_command_ex(norm('grep -rn foo src || rm -rf src'), repo)
    check('any other `||` is still refused', rc == 126 and 'REJECTED' in out, out[:80])

    print('Detector: scoped snapshot')
    with open(os.path.join(repo, 'src', 'b.cpp'), 'w') as f:
        f.write('int b;\n')
    snap = det.materialize_snapshot(repo, base=tempfile.mkdtemp(), only={'src/a.cpp'})
    got = sorted(os.path.relpath(os.path.join(dp, f), snap) for dp, _, fs in os.walk(snap) for f in fs)
    check('only the scoped files are in the snapshot', got == ['src/a.cpp'], str(got))

    print('Cartographer --pr-scope')
    wt = tempfile.mkdtemp()
    sizes = {'src/core/Parser.cpp': 4000, 'src/core/Parser.h': 1000, 'src/models/Radio.h': 500,
             'src/models/Radio.cpp': 3000, 'src/gui/MainWindow.h': 500, 'src/gui/MainWindow.cpp': 9000,
             'src/App.h': 100}
    for rel, n in sizes.items():
        os.makedirs(os.path.dirname(os.path.join(wt, rel)), exist_ok=True)
        with open(os.path.join(wt, rel), 'w') as f:
            f.write('x' * n)
    scope, total = carto.pr_scope(cg, PARSE, wt, max_bytes=10 ** 6)
    check('changed file and its header come first', scope[:2] == ['src/core/Parser.cpp', 'src/core/Parser.h'],
          str(scope))
    check('callers within 2 calls come with their .cpp', 'src/models/Radio.cpp' in scope
          and 'src/gui/MainWindow.cpp' in scope and 'src/App.h' not in scope, str(scope))
    check('the byte total is reported', total == sum(sizes[f] for f in scope), str(total))
    small, small_total = carto.pr_scope(cg, PARSE, wt, max_bytes=9000)
    check('the byte cap holds', small_total <= 9000 and 'src/gui/MainWindow.cpp' not in small, str(small))

    print('antares-pr: combining class runs')
    apr = load('antares_pr', 'antares-pr.py')
    check('the inferred CWE goes first', apr.class_order(['CWE-416', 'CWE-787', 'CWE-20'], 'CWE-787')
          == ['CWE-787', 'CWE-416', 'CWE-20'])
    comb = apr.combine({
        'CWE-416': {'verdict': 'localized', 'candidates': ['a.cpp', 'b.cpp']},
        'CWE-787': {'verdict': 'localized', 'candidates': ['b.cpp']},
        'CWE-20': {'verdict': 'no_candidates', 'candidates': []}})
    check('files named by more classes rank first', comb['candidates'] == ['b.cpp', 'a.cpp'], str(comb['candidates']))
    check('reasons name the classes', comb['candidate_reasons']['b.cpp'] == 'named for CWE-416, CWE-787',
          str(comb['candidate_reasons']))
    check('verdict localized, source inferred, top class', comb['verdict'] == 'localized'
          and comb['cwe_source'] == 'inferred' and comb['cwe'] == 'CWE-416', str(comb))
    none = apr.combine({'CWE-416': {'verdict': 'clean', 'candidates': []},
                        'CWE-787': {'verdict': 'clean', 'candidates': []}})
    check('all classes clean: clean', none['verdict'] == 'clean' and none['candidates'] == [])
    check('all classes errored: error', apr.combine({'CWE-416': {'verdict': 'error'}})['verdict'] == 'error')

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        sys.exit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
