"""Unit tests for bin/pf-ensure-anchor.sh.

Run: python3 tests/test_pf_ensure_anchor.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: after the script runs, pf.conf contains the
com.aetherclaude anchor and load lines exactly once, every other line is
unchanged, and a file that fails to parse is never installed.
"""
import os
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(_HERE, '..', 'bin', 'pf-ensure-anchor.sh')
ANCHOR = 'anchor "com.aetherclaude"'
LOAD = 'load anchor "com.aetherclaude" from "/etc/pf.anchors/com.aetherclaude"'
STOCK = ('scrub-anchor "com.apple/*"\n'
         'anchor "com.apple/*"\n'
         'load anchor "com.apple" from "/etc/pf.anchors/com.apple"\n')

_FAILED = []


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


def run(conf, pfctl='/bin/true'):
    p = subprocess.run(['/bin/bash', SCRIPT, conf], capture_output=True, text=True,
                       env={**os.environ, 'PFCTL': pfctl})
    return p.returncode, p.stdout.strip()


def conf_with(text):
    fd, path = tempfile.mkstemp(suffix='.conf')
    with os.fdopen(fd, 'w') as f:
        f.write(text)
    return path


def lines(path):
    with open(path) as f:
        return f.read().splitlines()


def main():
    print('stock pf.conf')
    c = conf_with(STOCK)
    rc, out = run(c)
    got = lines(c)
    check('adds both lines after the stock rules', rc == 0 and out == 'added'
          and got == STOCK.splitlines() + [ANCHOR, LOAD], f'{rc} {out} {got}')
    check('keeps a backup of the original', lines(c + '.bak-aetherclaude') == STOCK.splitlines())
    rc, out = run(c)
    check('a second run changes nothing', rc == 0 and out == 'present'
          and lines(c) == STOCK.splitlines() + [ANCHOR, LOAD], f'{rc} {out}')

    print('half-present')
    c = conf_with(STOCK + ANCHOR + '\n')
    rc, out = run(c)
    check('one line present: ends with both, no duplicates', out == 'added'
          and lines(c).count(ANCHOR) == 1 and lines(c).count(LOAD) == 1
          and lines(c)[-2:] == [ANCHOR, LOAD], str(lines(c)))

    print('parse failure')
    c = conf_with(STOCK)
    rc, out = run(c, pfctl='/bin/false')
    check('a file that does not parse is not installed',
          rc != 0 and lines(c) == STOCK.splitlines()
          and not os.path.exists(c + '.bak-aetherclaude'), f'{rc} {out}')
    check('no temp file is left behind',
          not [f for f in os.listdir(os.path.dirname(c))
               if f.startswith(os.path.basename(c) + '.') and not f.endswith('.bak-aetherclaude')])

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        sys.exit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
