#!/usr/bin/env python3
"""antares-pr — run the Antares Detector on a pull request the way its model
card describes: one run per vulnerability class, each given only that CWE's
description, on a repository small enough for its 15-command budget.

The "repository" is the PR's scope from Cartographer (codegraph-cartographer.py
--pr-scope): the changed code files and the callers and callees within two
calls, under 10 MB. No class is named by a person; the harness asks about
each class in CLASSES (the inferred one, if any, first).

Every run is 'inferred' (the harness chose the class), so verdicts stay
'localized' and nothing is commented unless the Validator confirms a file.
The combined result goes to the per-PR cache the Validator and the dashboard
read: candidates ordered by how many classes named them, then rank.

Usage:
  antares-pr.py --repo PR_HEAD --diff DIFF --pr N --out CACHE [--latest FEED]
                [--first-cwe CWE-N] [--classes CWE-416,CWE-415,...]
Prints the combined JSON. Fail-open: errors give verdict 'error'.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
DETECTOR = os.path.join(HERE, 'antares-detector.py')
CARTOGRAPHER = os.path.join(HERE, 'codegraph-cartographer.py')
PYTHON = '/usr/bin/python3'
# Memory-safety and input classes that fit a C++/Qt codebase.
CLASSES = ['CWE-416', 'CWE-415', 'CWE-787', 'CWE-125', 'CWE-190', 'CWE-20', 'CWE-770']
RUN_TIMEOUT = 900


def class_order(classes, first=''):
    return ([first] if first else []) + [c for c in classes if c != first]


def combine(runs):
    """One result from per-class detector results ({cwe: result})."""
    named, best, reasons = {}, {}, {}
    for cwe, r in runs.items():
        for i, f in enumerate(r.get('candidates') or []):
            named.setdefault(f, []).append(cwe)
            best[f] = min(best.get(f, i), i)
            why = (r.get('candidate_reasons') or {}).get(f)
            if why and f not in reasons:
                reasons[f] = why
    cands = sorted(named, key=lambda f: (-len(named[f]), best[f], f))
    for f in cands:
        tag = 'named for ' + ', '.join(named[f])
        reasons[f] = f'{tag}: {reasons[f]}' if f in reasons else tag
    counts = {}
    for f in cands:
        for c in named[f]:
            counts[c] = counts.get(c, 0) + 1
    top = max(counts, key=lambda c: (counts[c], -list(runs).index(c))) if counts else ''
    verdicts = [r.get('verdict') for r in runs.values()]
    if cands:
        verdict = 'localized'
    elif verdicts and all(v == 'clean' for v in verdicts):
        verdict = 'clean'
    elif any(v in ('no_candidates', 'clean', 'clean_unverified', 'budget_exhausted') for v in verdicts):
        verdict = 'no_candidates'
    else:
        verdict = 'error'
    return {
        'verdict': verdict, 'candidates': cands, 'candidate_reasons': reasons,
        'cwe': top, 'cwe_source': 'inferred',
        'rationale': '; '.join(f"{c}: {', '.join(f for f in cands if c in named[f])}"
                               for c in runs if counts.get(c)),
        'classes': [{'cwe': c, 'verdict': r.get('verdict'), 'candidates': r.get('candidates') or [],
                     'commands_used': r.get('commands_used'), 'elapsed_s': r.get('elapsed_s'),
                     'error': r.get('error')} for c, r in runs.items()],
    }


def scope_files(repo, diff, out_path):
    proc = subprocess.run([PYTHON, CARTOGRAPHER, '--pr-scope', diff, '--repo', repo],
                          capture_output=True, text=True, timeout=300)
    files = [l for l in proc.stdout.splitlines() if l.strip()]
    with open(out_path, 'w') as fh:
        fh.write(''.join(f + '\n' for f in files))
    return files


def run_class(repo, cwe, scope_path, pr):
    argv = [PYTHON, DETECTOR, '--repo', repo, '--cwe', cwe, '--cwe-source', 'inferred',
            '--prompt', 'card', '--scope-file', scope_path, '--issue', str(pr)]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=RUN_TIMEOUT)
        return json.loads(proc.stdout)
    except (subprocess.SubprocessError, ValueError) as e:
        return {'verdict': 'error', 'error': f'{type(e).__name__}: {e}', 'candidates': []}


def atomic_write(path, text):
    if not path:
        return
    tmp = path + '.tmp'
    with open(tmp, 'w') as fh:
        fh.write(text)
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', required=True)
    ap.add_argument('--diff', required=True)
    ap.add_argument('--pr', required=True)
    ap.add_argument('--out', required=True, help='Per-PR cache (data/antares/issue-<N>.json).')
    ap.add_argument('--latest', default='', help='Dashboard feed (antares-latest.json).')
    ap.add_argument('--first-cwe', default='')
    ap.add_argument('--classes', default=','.join(CLASSES))
    a = ap.parse_args()
    started = time.time()
    work = tempfile.mkdtemp(prefix='antares-pr-')
    try:
        scope_path = os.path.join(work, 'scope.txt')
        scope = scope_files(a.repo, a.diff, scope_path)
        if not scope:
            res = {'verdict': 'skipped', 'note': 'no changed code in the PR', 'candidates': [],
                   'classes': []}
        else:
            runs = {}
            for cwe in class_order([c for c in a.classes.split(',') if c], a.first_cwe):
                runs[cwe] = run_class(a.repo, cwe, scope_path, a.pr)
            res = combine(runs)
        res['scope_files'] = len(scope)
    except Exception as e:  # fail-open: the Detector is advisory
        res = {'verdict': 'error', 'error': f'{type(e).__name__}: {e}', 'candidates': [], 'classes': []}
    finally:
        shutil.rmtree(work, ignore_errors=True)
    res.update(issue=a.pr, mode='pr-class-sweep', elapsed_s=round(time.time() - started, 1),
               generated_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    payload = json.dumps(res, indent=2)
    for path in (a.out, a.latest):
        try:
            atomic_write(path, payload)
        except OSError as e:
            print(f'antares-pr: could not write {path}: {e}', file=sys.stderr)
    print(payload)
    return 0


if __name__ == '__main__':
    sys.exit(main())
