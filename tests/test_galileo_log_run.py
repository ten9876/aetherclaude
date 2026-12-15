"""Tests for bin/galileo-log-run.py's transcript choice.

Run: python3 tests/test_galileo_log_run.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: a run is forwarded with the transcript whose first
prompt names it, even when another run in the same folder wrote a newer one.
"""
import importlib.util
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('glr', os.path.join(HERE, '..', 'bin', 'galileo-log-run.py'))
glr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(glr)
_FAILED = []


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


def transcript(d, name, prompt, age):
    p = os.path.join(d, name)
    with open(p, 'w') as f:
        f.write(json.dumps({'type': 'user', 'message': {'role': 'user', 'content': prompt}}) + '\n')
    t = time.time() - age
    os.utime(p, (t, t))
    return p


def main():
    d = tempfile.mkdtemp()
    mine = transcript(d, 'a.jsonl', '\nYou are AetherClaude, reviewing PR #7923 on AetherSDR.', 60)
    other = transcript(d, 'b.jsonl', '\nYou are AetherClaude, reviewing PR #7924 on AetherSDR. See #7923.', 5)
    longer = transcript(d, 'c.jsonl', '\nYou are AetherClaude, reviewing PR #79231 on AetherSDR.', 1)
    check('newest transcript names this run: kept', glr.pick_transcript(other, 'review', '7924') == other)
    check('newest is another review: the run\'s own is taken', glr.pick_transcript(longer, 'review', '7923') == mine)
    check('a mention of #7923 in another review does not count', glr.pick_transcript(other, 'review', '7923') == mine)
    old = transcript(d, 'd.jsonl', '\nYou are AetherClaude, reviewing PR #7000 on AetherSDR.', 8 * 3600)
    check('no recent transcript names the run: falls back to what was passed',
          glr.pick_transcript(other, 'review', '7000') == other)
    e = tempfile.mkdtemp()
    impl = transcript(e, 'x.jsonl', '\nYou are AetherClaude, implementing a fix for AetherSDR issue #3689.', 10)
    check('implement: the issue number matches', glr.pick_transcript(impl, 'implement', '3689') == impl)
    check('no ref or no path: unchanged', glr.pick_transcript('', 'review', '1') == '' and glr.pick_transcript(mine, 'review', '') == mine)
    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        raise SystemExit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
