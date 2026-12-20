"""Debug builds of PRs and of the agent's own fixes, requested from the sandboxed builder.

  build_check.py pr N   build PR N merged with main, once per head commit
  build_check.py wait N SHA             the report on that head for the reviewer's prompt
  build_check.py fix N WORKTREE         build the worktree's HEAD for issue N; print the report
                                        exit 0 passed, 1 failed, 2 no result

ac-check@.service does the build (see bin/debug-build.sh). Everything it
returns was produced while running the change under test, so it is read as
untrusted text.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from ac_host import HOST
from ac_request import send

BIN = Path(__file__).resolve().parent
CHECKS = Path('/srv/aetherclaude/checks')
RESULTS = Path('/var/lib/ac-check')
STATE = Path(HOST['AC_STATE'], 'builds')
WORKSPACE = HOST['AC_WORKSPACE']
REPO = 'aethersdr/AetherSDR'
MARK = '<!-- aetherclaude-debug-build -->'
MAX_RESULT = 1 << 20
BUILD_LIMIT = 5 * 3600
WAIT_LIMIT = 90 * 60
FLAGS = 'Debug, AddressSanitizer and UndefinedBehaviorSanitizer'


def log(message):
    print(message, file=sys.stderr, flush=True)


def git(*args, cwd=None, check=True):
    return subprocess.run(['git', '-C', str(cwd or WORKSPACE), *args], capture_output=True, text=True, check=check, timeout=900)


# ── Results ──────────────────────────────────────────────────────────────

def text(value, limit=300):
    """One line of builder output that cannot end a code block or add a line."""
    value = value if isinstance(value, str) else ''
    return ''.join(c if c.isprintable() else ' ' for c in value).replace(chr(96), "'")[:limit]


def lines(value, count):
    return [text(v) for v in value[:count]] if isinstance(value, list) else []


def names(value, count=200):
    return [n for n in lines(value, count) if re.fullmatch(r'[\w.:+-]{1,200}', n)]


def read_json(path):
    """A regular file's JSON object, never through a symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_RESULT:
                return {}
            data = json.loads(f.read(MAX_RESULT))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def parse_result(data):
    if data.get('state') not in ('passed', 'failed', 'error'):
        return {'state': 'error', 'errors': ['the build ended without a result']}
    if data['state'] == 'error':
        return {'state': 'error', 'errors': ['the build or its tests did not finish']}
    failed = [f for f in data.get('failed') or [] if isinstance(f, dict)] if isinstance(data.get('failed'), list) else []
    tests = data.get('tests')
    return {
        'state': data['state'],
        'stage': data['stage'] if data.get('stage') in ('configure', 'build', 'tests') else 'error',
        'tests': tests if type(tests) is int else 0,
        'known': names(data.get('known')), 'flaky': names(data.get('flaky')),
        'errors': lines(data.get('errors'), 40), 'new_warnings': lines(data.get('new_warnings'), 20),
        'more_failed': data['more_failed'] if type(data.get('more_failed')) is int else 0,
        'failed': [{'test': text(f.get('test'), 120), 'output': lines(f.get('output'), 20),
                    'frames': lines(f.get('frames'), 6)} for f in failed[:25]],
    }


def describe(result):
    """The report as Markdown. The same text goes to reviewers, the fixer and PR comments."""
    state, out = result['state'], []
    fence = chr(96) * 3
    if state == 'skipped':
        return 'No debug build was needed: the change touches documentation only.'
    if state == 'error':
        why = '; '.join(result.get('errors') or []) or 'no result'
        return f'**There is no debug build result for this change** ({why}). Treat that as unknown, not as passed.'
    against = (f"merged with main at {result['base'][:9]}" if result.get('merged')
               else 'on its own, because it does not merge cleanly with main')
    if result['stage'] != 'tests':
        out.append(f"**The debug build failed** ({FLAGS}, {against}) while "
                   f"{'configuring' if result['stage'] == 'configure' else 'compiling'}:")
        out += ['', fence + 'text', *result['errors'], fence]
        return '\n'.join(out)
    count = len(result['failed']) + result['more_failed']
    if state == 'passed':
        out.append(f"**The debug build passed** ({FLAGS}, {against}): {result['tests']} tests, with no failure that main does not have.")
    else:
        out.append(f"**{count} test{'s fail' if count != 1 else ' fails'} in the debug build that pass on main** "
                   f"({FLAGS}, {against}, {result['tests']} tests):")
        for f in result['failed']:
            out += ['', f"{chr(96)}{f['test']}{chr(96)}", '', fence + 'text', *f['output'], *f['frames'], fence]
        if result['more_failed']:
            out += ['', f"{result['more_failed']} more are not listed."]
    if result['new_warnings']:
        out += ['', 'New compiler warnings:', '', fence + 'text', *result['new_warnings'], fence]
    notes = []
    if result['known']:
        notes.append(f"{len(result['known'])} tests fail here that also fail on main, always or at times. They are not counted.")
    if result['flaky']:
        notes.append('Failed once and passed when run alone: ' + ', '.join(result['flaky'][:10]) + '.')
    return '\n'.join(out + ([''] + notes if notes else []))


# ── Building ─────────────────────────────────────────────────────────────

def unit_state(unit):
    """The unit's ActiveState, or 'queued' while a start is pending. A unit that
    waits for another one still reads as inactive."""
    shown = subprocess.run(['systemctl', 'show', unit, '-p', 'ActiveState', '-p', 'Job'],
                           capture_output=True, text=True, timeout=30).stdout
    values = dict(line.split('=', 1) for line in shown.splitlines() if '=' in line)
    return 'queued' if values.get('Job', '0') not in ('', '0') else values.get('ActiveState', '')


def wait_for(unit, limit):
    """True once the unit has ended."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if unit_state(unit) in ('inactive', 'failed'):
            return True
        time.sleep(5)
    return False


def recipe():
    """Identifies how builds are made; main's result records it (build-source.sh)."""
    return hashlib.sha256((BIN / 'debug-build.sh').read_bytes()).hexdigest()


def baseline_for(repo, commit):
    """Main's result, from a build made the same way that has every main commit
    the change is based on. With an older one, failures that newer main commits brought would be
    blamed on the change. Main is built first if need be; {} if that fails."""
    fork = git('merge-base', 'origin/main', commit, cwd=repo).stdout.strip()
    for attempt in range(3):
        baseline = read_json(CHECKS / 'base/result.json')
        base = baseline.get('source')
        if isinstance(base, str) and re.fullmatch(r'[0-9a-f]{40}', base) and baseline.get('recipe') == recipe() \
                and git('merge-base', '--is-ancestor', fork, base, cwd=repo, check=False).returncode == 0:
            return baseline
        if attempt == 2:
            break
        log(f'main has to be built first: its last build does not cover {fork[:9]} or was made differently')
        # The second request starts a new build if one from before was running.
        if send('build') != 'queued' or not wait_for('ac-build.service', BUILD_LIMIT):
            break
    return {}


def build(name, repo, commit):
    """Build commit merged with the main that the baseline was built from."""
    STATE.mkdir(exist_ok=True)
    with open(STATE / f'{name}.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        baseline = baseline_for(repo, commit)
        base = baseline.get('source')
        if not base:
            return {'state': 'error', 'errors': ['main has not been built at a commit this change can be compared with']}
        merge = git('merge-tree', '--write-tree', '--no-messages', base, commit, cwd=repo, check=False)
        if merge.returncode not in (0, 1):
            return {'state': 'error', 'errors': ['the merge with main could not be prepared']}
        tree = merge.stdout.split()[0] if merge.returncode == 0 else commit
        return {**against(run_build(name, repo, tree), baseline), 'merged': merge.returncode == 0, 'base': base}


def run_build(name, repo, tree):
    """Build and test exactly these files in the sandbox."""
    tar = CHECKS / f'in/{name}.tar'
    try:
        git('archive', '-o', str(tar), tree, cwd=repo)
        started = time.time()
        if send(f'check-{name}') != 'queued':
            return {'state': 'error', 'errors': ['the build could not be started']}
        if not wait_for(f'ac-check@{name}.service', BUILD_LIMIT):
            return {'state': 'error', 'errors': ['the build did not end in time']}
    finally:
        tar.unlink(missing_ok=True)
    path = RESULTS / name / 'result.json'
    fresh = path.is_file() and path.lstat().st_mtime >= started - 2
    return parse_result(read_json(path) if fresh else {})


def against(result, baseline):
    """Main may be rebuilt while a change waits for its turn. Failures that the
    main it was merged with already had are not the change's."""
    old = set(names(baseline.get('failing'), 2000))
    mine = [f for f in result.get('failed', []) if f['test'] not in old]
    known = sorted({*result.get('known', []), *(f['test'] for f in result.get('failed', []) if f['test'] in old)})
    if result['state'] != 'failed' or result['stage'] != 'tests' or len(mine) == len(result['failed']):
        return result
    return {**result, 'failed': mine, 'known': known, 'state': 'failed' if mine or result['more_failed'] else 'passed'}


def connect(repo, ref):
    """Fetch history until ref and main meet. The workspace is a shallow clone,
    and a pull request may have left main long ago."""
    for step in ('--deepen=500', '--deepen=3000', '--unshallow', None):
        if git('merge-base', 'origin/main', ref, cwd=repo, check=False).returncode == 0:
            return
        if step and git('rev-parse', '--is-shallow-repository', cwd=repo).stdout.strip() == 'true':
            git('fetch', '-q', '--no-tags', step, 'origin', '+refs/heads/main:refs/remotes/origin/main', ref_source(ref) + ':' + ref, cwd=repo)
    raise RuntimeError(f'{ref} shares no history with main')


def ref_source(ref):
    """The GitHub ref that refs/ac-checks/pr-N was fetched from."""
    return f"+refs/pull/{ref.rsplit('-', 1)[1]}/head"


def documentation_only(repo, commit):
    base = git('merge-base', 'origin/main', commit, cwd=repo).stdout.strip()
    changed = git('diff', '--name-only', '--no-renames', '-z', base, commit, cwd=repo).stdout.split('\0')[:-1]
    return bool(changed) and all(f.endswith('.md') or f.startswith('docs/') for f in changed)


# ── Pull requests ────────────────────────────────────────────────────────

def api(method, endpoint, body=None):
    token = subprocess.run([str(BIN / 'github-app-token.sh')], capture_output=True, text=True, check=True, timeout=90).stdout.strip()
    STATE.mkdir(exist_ok=True)
    args, sent = [sys.executable, str(BIN / 'gh-request.py'), method, endpoint], None
    if body is not None:
        sent = STATE / f'request-{os.getpid()}.json'
        sent.write_text(json.dumps(body))
        args.append(str(sent))
    try:
        reply = json.loads(subprocess.run(args, input=token + '\n', capture_output=True, text=True, check=True, timeout=90).stdout)
    finally:
        if sent:
            sent.unlink()
    if isinstance(reply, dict) and ('error' in reply or str(reply.get('status', '')).startswith(('4', '5'))):
        raise RuntimeError(f"GitHub {method} {endpoint}: {reply.get('error') or reply.get('message')}")
    return reply


def saved(number):
    return read_json(STATE / f'pr-{number}.json')


def save(number, data):
    tmp = STATE / f'pr-{number}.json.new'
    tmp.write_text(json.dumps(data))
    tmp.replace(STATE / f'pr-{number}.json')


def publish(number, commit, result, comment):
    """Comment on a failure, and keep that one comment current. A pass is silent."""
    if result['state'] not in ('passed', 'failed') or (result['state'] == 'passed' and not comment):
        return comment
    body = {'body': f'{MARK}\n{describe(result)}\n\n<sub>AetherClaude built commit {commit[:9]}. '
                    'This comment is updated when new commits are pushed.</sub>'}
    if comment:
        api('PATCH', f'/repos/{REPO}/issues/comments/{comment}', body)
        return comment
    return api('POST', f'/repos/{REPO}/issues/{number}/comments', body)['id']


def check_pr(number):
    """Build the PR's head, and again if it moved meanwhile."""
    for _ in range(6):
        pr, old = api('GET', f'/repos/{REPO}/pulls/{number}'), saved(number)
        if pr['state'] != 'open' or pr['draft']:
            return log(f'PR #{number} is closed or a draft')
        if old.get('sha') == pr['head']['sha'] and old['result']['state'] != 'error':
            return log(f"PR #{number} {old['sha'][:9]} is already built: {old['result']['state']}")
        ref = f'refs/ac-checks/pr-{number}'
        git('fetch', '-q', '--no-tags', 'origin', '+refs/heads/main:refs/remotes/origin/main', f'+refs/pull/{number}/head:{ref}')
        connect(WORKSPACE, ref)
        commit = git('rev-parse', ref).stdout.strip()
        result = {'state': 'skipped'} if documentation_only(WORKSPACE, commit) else build(f'pr-{number}', WORKSPACE, commit)
        log(f"PR #{number} {commit[:9]}: {result['state']} {result.get('stage', '')}")
        comment = old.get('comment')
        save(number, {'sha': commit, 'result': result, 'comment': comment})
        try:
            comment = publish(number, commit, result, comment)
        except Exception as e:
            log(f'PR #{number}: the comment failed: {e}')
        save(number, {'sha': commit, 'result': result, 'comment': comment})
        if result['state'] == 'error':
            return None


def wait_pr(number, sha):
    """The report on this head. A check that is missing is started, once."""
    unit, asked, end = f'ac-pr-check@{number}.service', False, time.monotonic() + WAIT_LIMIT
    while time.monotonic() < end:
        old = saved(number)
        done = unit_state(unit) in ('inactive', 'failed')
        if old.get('sha') == sha and (old['result']['state'] != 'error' or (asked and done)):
            return describe(old['result'])
        if done:
            if asked:
                break
            if send(f'verify-pr-{number}') != 'queued':
                break
            asked = True
        time.sleep(5)
    return describe({'state': 'error', 'errors': ['the build did not finish in time']})


def main(args):
    if args[0] == 'pr':
        check_pr(int(args[1]))
    elif args[0] == 'wait':
        print(wait_pr(int(args[1]), args[2]) if CHECKS.is_dir() else 'No debug build ran for this PR.')
    elif args[0] == 'fix':
        if not CHECKS.is_dir():
            return 2
        commit = git('rev-parse', 'HEAD', cwd=args[2]).stdout.strip()
        result = build(f'issue-{int(args[1])}', args[2], commit)
        print(describe(result))
        return {'passed': 0, 'failed': 1}.get(result['state'], 2)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
