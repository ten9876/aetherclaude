#!/usr/bin/env python3
"""Bring the Linux host to the newest commit on main. Run as root.

ac-deploy.timer starts the installed copy of this script, never the one in the
tree being deployed. A commit is applied only when it is signed by a key in
ALLOWED_KEYS and descends from the live REVISION, and only after its own tests
pass in a sandbox with no network. The change waits for a gap between agent
runs, and is undone when a health check that passed before it fails after it.

Units are installed but never enabled, so a unit that is off stays off. The
firewall and the proxy are reloaded, not restarted: other units require them.

  ac-deploy.py             deploy if main has moved
  ac-deploy.py --dry-run   verify and test, print the plan, change nothing live
  ac-deploy.py --retry     also try a commit whose last deploy failed
"""
import argparse
import fcntl
import filecmp
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

REMOTE = 'https://github.com/aethersdr/aetherclaude.git'
ALLOWED_KEYS = {
    '5A382574F57BCA0F64D4F6AFEE65F3AEB3C84A9A',  # maintainer
    '968479A1AFF927E37D1A566BB5690EEEBB952194',  # GitHub, signs merged pull requests
}
# Top-level names in the live tree that are not from git.
RUNTIME = {'.venv', 'models', 'node-otel', 'node-otel.new', 'REVISION'}
# Top-level names in git that the host does not use.
UNUSED = {'.claude', '.env.example', '.galileo', '.github', '.gitignore', 'docs'}
LIB = '/usr/local/lib/aetherclaude'
HOST_FILES = {
    'config/nftables/aetherclaude.nft': '/etc/nftables.d/aetherclaude.nft',
    'config/tinyproxy/linux.conf': '/etc/tinyproxy/tinyproxy.conf',
    'config/tinyproxy/allowlist': '/etc/tinyproxy/allowlist',
    'config/host/aetherclaude.sysusers': '/etc/sysusers.d/aetherclaude.conf',
    'config/host/aetherclaude.tmpfiles': '/etc/tmpfiles.d/aetherclaude.conf',
    'config/otelcol/config.yaml': '/etc/aetherclaude/otelcol.yaml',
    'config/tetragon/aetherclaude.yaml': '/etc/tetragon/tetragon.tp.d/aetherclaude.yaml',
    'config/tetragon/fork.yaml': '/etc/tetragon/tetragon.tp.d/fork.yaml',
    'config/tetragon/export-allowlist': '/etc/tetragon/tetragon.conf.d/export-allowlist',
    'config/systemd/ollama.conf': '/etc/systemd/system/ollama.service.d/aetherclaude.conf',
    'config/systemd/Splunkd.service.d/10-trial.conf': '/etc/systemd/system/Splunkd.service.d/10-trial.conf',
    'bin/ac-deploy.py': f'{LIB}/ac-deploy.py',
    'bin/cloudflared-watchdog.sh': f'{LIB}/cloudflared-watchdog.sh',
    'bin/dispatch.py': f'{LIB}/dispatch.py',
    'bin/jobserver.py': f'{LIB}/jobserver.py',
    'bin/linux-bridge.py': f'{LIB}/linux-bridge.py',
    'bin/refresh-github-ranges.py': f'{LIB}/refresh-github-ranges.py',
    'bin/svc': f'{LIB}/svc',
}
WATCHED = ['ac-dashboard.service', 'ac-dc-gateway.service', 'ac-dispatch.socket', 'ac-firewall.service',
           'ac-netlog.service', 'ac-otelcol.service', 'ac-proc-bridge.service', 'cloudflared.service',
           'ollama.service', 'tetragon.service', 'tinyproxy.service']
RESTARTABLE = {'ac-dashboard.service', 'ac-dc-gateway.service', 'ac-dispatch.socket', 'ac-jobserver.service',
               'ac-netlog.service',
               'ac-otelcol.service', 'ac-proc-bridge.service'}
IDLE_WAIT = 20 * 60


class DeployError(Exception):
    """The commit must not go live; it is not tried again until main moves."""


def log(message):
    print(message, flush=True)


def run(*cmd, check=True, timeout=300, **kw):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout, **kw)
    if check and p.returncode:
        raise RuntimeError(f'{" ".join(map(str, cmd[:4]))} exited {p.returncode}: {p.stdout.strip()[-600:]}')
    return p


# ── Files ────────────────────────────────────────────────────────────────

def tree_files(root, skip):
    found = {}
    for base, dirs, names in os.walk(root):
        if Path(base) == Path(root):
            dirs[:] = [d for d in dirs if d not in skip]
            names = [n for n in names if n not in skip]
        for name in names + [d for d in dirs if os.path.islink(os.path.join(base, d))]:
            path = Path(base, name)
            found[str(path.relative_to(root))] = path
    return found


def same(a, b):
    if a.is_symlink() or b.is_symlink():
        return a.is_symlink() and b.is_symlink() and os.readlink(a) == os.readlink(b)
    return (b.is_file() and (a.stat().st_mode & 0o777) == (b.stat().st_mode & 0o777)
            and filecmp.cmp(a, b, shallow=False))


def put(src, dst, mode=None):
    """Replace dst by rename, so a script that is running keeps its old file."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f'.{dst.name}.ac-deploy'
    tmp.unlink(missing_ok=True)
    shutil.copy2(src, tmp, follow_symlinks=False)
    if mode is not None:
        tmp.chmod(mode)
    os.replace(tmp, dst)


def tree_changes(new, live):
    want, have = tree_files(new, UNUSED | RUNTIME), tree_files(live, RUNTIME)
    changed = sorted(r for r, p in want.items() if r not in have or not same(p, have[r]))
    return changed, sorted(set(have) - set(want))


def sync_tree(new, live):
    changed, removed = tree_changes(new, live)
    for rel in changed:
        put(Path(new, rel), Path(live, rel))
    for rel in removed:
        path = Path(live, rel)
        path.unlink()
        for parent in path.parents:
            if parent == Path(live) or any(parent.iterdir()):
                break
            parent.rmdir()
    return changed + removed


def host_files(tree):
    files = {dst: Path(tree, src) for src, dst in HOST_FILES.items()}
    for unit in sorted(Path(tree, 'config/systemd').glob('ac-*.*')):
        if unit.suffix in ('.service', '.socket', '.timer', '.slice'):
            files[f'/etc/systemd/system/{unit.name}'] = unit
    return {dst: src for dst, src in files.items() if src.is_file()}


def host_changes(tree, root='/'):
    changed = []
    for dst, src in host_files(tree).items():
        live = Path(root, dst.lstrip('/'))
        if not live.is_file() or not filecmp.cmp(src, live, shallow=False):
            changed.append(dst)
    return changed


def dashboard_files(tree):
    """The dashboard and every helper module it names."""
    main = Path(tree, 'bin/tetragon-dashboard.py')
    text = main.read_text() if main.is_file() else ''
    words = set(re.findall(r'\w+', text))
    return {'bin/tetragon-dashboard.py'} | {f'bin/{p.name}' for p in Path(tree, 'bin').glob('*.py')
                                            if p.stem in words or f"__file__)), '{p.name}')" in text}


def plan_actions(tree, tree_changed, host_changed):
    """Service commands for a set of changed files, in the order to run them."""
    host = set(host_changed)
    units = {Path(d).name for d in host if re.fullmatch(r'/etc/systemd/system/[^/]+', d)}
    restart = {u for u in units if u in RESTARTABLE or u.endswith('.timer')}
    steps = []
    if any(d.startswith('/etc/systemd/system/') for d in host):
        steps.append(['systemctl', 'daemon-reload'])
    if '/etc/sysusers.d/aetherclaude.conf' in host:
        steps.append(['systemd-sysusers', '/etc/sysusers.d/aetherclaude.conf'])
    if '/etc/tmpfiles.d/aetherclaude.conf' in host:
        steps.append(['systemd-tmpfiles', '--create', '/etc/tmpfiles.d/aetherclaude.conf'])
    if '/etc/nftables.d/aetherclaude.nft' in host:
        # The reload puts back the static GitHub ranges; fetch the current ones.
        steps += [['systemctl', 'reload', 'ac-firewall.service'],
                  ['systemctl', 'start', '--no-block', 'ac-github-ranges.service']]
    if any(d.startswith('/etc/tinyproxy/') for d in host):
        steps.append(['systemctl', 'reload', 'tinyproxy.service'])
    if '/etc/aetherclaude/otelcol.yaml' in host:
        restart.add('ac-otelcol.service')
    if any(d.startswith('/etc/tetragon/') for d in host):
        restart.add('tetragon.service')
    if '/etc/systemd/system/ollama.service.d/aetherclaude.conf' in host:
        restart.add('ollama.service')
    if f'{LIB}/jobserver.py' in host:
        restart.add('ac-jobserver.service')
    if f'{LIB}/linux-bridge.py' in host:
        restart |= {'ac-proc-bridge.service', 'ac-netlog.service'}
    if any(c in dashboard_files(tree) or c.startswith('config/host/') for c in tree_changed):
        restart.add('ac-dashboard.service')
    return steps + [['systemctl', 'try-restart', u] for u in sorted(restart)]


# ── Trust ────────────────────────────────────────────────────────────────

def signer(status):
    """The primary key of a good signature in gpg --status-fd output, else None."""
    words = [l.split()[1:] for l in status.splitlines() if l.startswith('[GNUPG:] ')]
    kinds = {w[0] for w in words if w}
    if 'GOODSIG' not in kinds or kinds & {'BADSIG', 'ERRSIG', 'EXPSIG', 'EXPKEYSIG', 'REVKEYSIG'}:
        return None
    valid = [w for w in words if w[0] == 'VALIDSIG']
    return valid[0][-1] if len(valid) == 1 else None


class Deployer:
    def __init__(self, live, state, root='/', remote=REMOTE, keys=ALLOWED_KEYS):
        self.live, self.state, self.root = Path(live), Path(state), Path(root)
        self.remote, self.keys = remote, keys
        self.git_dir, self.prev = self.state / 'repo.git', self.state / 'previous'
        self.pending = self.state / 'in-progress'
        self.stage = self.state / 'next'

    def git(self, *args, **kw):
        env = {'PATH': '/usr/bin', 'HOME': str(self.state), 'GNUPGHOME': str(self.state / 'gnupg'),
               'GIT_CONFIG_NOSYSTEM': '1', 'GIT_TERMINAL_PROMPT': '0', 'LC_ALL': 'C'}
        return run('git', f'--git-dir={self.git_dir}', *args, env=env, **kw)

    def fetch(self):
        if not self.git_dir.exists():
            run('git', 'init', '--quiet', '--bare', str(self.git_dir))
        self.git('fetch', '--quiet', '--no-tags', self.remote, '+refs/heads/main:refs/heads/main')
        return self.git('rev-parse', 'refs/heads/main').stdout.strip()

    def verify(self, live_rev, sha):
        status = self.git('verify-commit', '--raw', sha, check=False).stdout
        if signer(status) not in self.keys:
            raise DeployError(f'{sha[:8]} is not signed by an accepted key')
        if self.git('merge-base', '--is-ancestor', live_rev, sha, check=False).returncode:
            raise DeployError(f'{sha[:8]} does not descend from the live revision {live_rev[:8]}')

    def extract(self, sha):
        shutil.rmtree(self.stage, ignore_errors=True)
        self.stage.mkdir(mode=0o755)
        tar = self.state / 'next.tar'
        self.git('-c', 'tar.umask=022', 'archive', f'--output={tar}', sha)
        run('tar', '-xf', str(tar), '-C', str(self.stage), '--no-same-owner')
        tar.unlink()
        return self.stage

    # ── Checks before the change ─────────────────────────────────────────
    def test(self, tree):
        script = r'''cd "$1" || exit 1
bash -n bin/run-agent.sh && node --check bin/github-mcp-server.js || exit 1
one() { out=$(timeout 180 "$0" -B "$1" 2>&1) || { echo "FAILED $1"; echo "$out" | tail -8; exit 1; }; }
export -f one
printf '%s\0' tests/test_*.py | xargs -0 -P 4 -I{} bash -c 'one "$1"' "$2" {}'''
        p = run('systemd-run', '--quiet', '--wait', '--pipe', '--collect',
                *[a for prop in ('DynamicUser=yes', 'PrivateNetwork=yes', 'ProtectHome=yes', 'ProtectSystem=strict',
                                 'PrivateTmp=yes', 'PrivateDevices=yes', 'NoNewPrivileges=yes', 'MemoryMax=4G',
                                 'CPUQuota=400%', 'RuntimeMaxSec=900') for a in ('-p', prop)],
                'bash', '-c', script, 'test', str(tree), str(self.live / '.venv/bin/python3'),
                check=False, timeout=960)
        if p.returncode:
            raise DeployError(f'tests failed: {p.stdout.strip()[-1200:]}')

    def validate(self, tree, host_changed):
        files = host_files(tree)
        if '/etc/nftables.d/aetherclaude.nft' in host_changed:
            p = run('nft', '-c', '-f', str(files['/etc/nftables.d/aetherclaude.nft']), check=False)
            if p.returncode:
                raise DeployError(f'firewall rules do not load: {p.stdout.strip()[-400:]}')

    def wait_for_gap(self):
        end = time.monotonic() + IDLE_WAIT
        while time.monotonic() < end:
            if not run('systemctl', 'list-units', 'ac-run@*', '--state=active,activating,deactivating',
                       '--no-legend', '--plain').stdout.strip():
                return
            time.sleep(2)
        log(f'no gap between agent runs in {IDLE_WAIT // 60} min; deploying alongside them')

    def problems(self):
        """Names of the health checks that fail now."""
        bad = {u for u in WATCHED if run('systemctl', 'is-active', '--quiet', u, check=False).returncode}

        def code(*args):
            return run('curl', '-sS', '-o', '/dev/null', '-m', '10', *args, check=False).stdout.strip()
        if code('-w', '%{http_code}', 'http://127.0.0.1:8080/') != '200':
            bad.add('dashboard page')
        if code('-w', '%{http_code}', '--data', '{}', 'http://127.0.0.1:8080/webhook') != '401':
            bad.add('unsigned webhook refused')
        if '403' not in code('-w', '%{http_connect}', '-x', 'http://127.0.0.1:8888', 'https://example.com/'):
            bad.add('proxy refuses unlisted hosts')
        try:
            h = json.loads(run('curl', '-sS', '-m', '10', 'http://127.0.0.1:18970/health').stdout)
            if any(h[k]['state'] != 'running' for k in ('api', 'guardrail', 'telemetry', 'watcher')):
                bad.add('gateway health')
        except (RuntimeError, ValueError, KeyError, TypeError):
            bad.add('gateway health')
        check = ('import json,runpy,sys; '
                 f'runpy.run_path("{LIB}/linux-bridge.py")["verified_count"](json.load(sys.stdin))')
        table = run('nft', '-j', 'list', 'table', 'inet', 'aetherclaude', check=False).stdout
        if run(sys.executable, '-I', '-c', check, input=table, check=False).returncode:
            bad.add('agent firewall rules')
        return bad

    def new_problems(self, before, wait=90):
        end = time.monotonic() + wait
        while True:
            new = self.problems() - before
            if not new or time.monotonic() > end:
                return new
            time.sleep(3)

    # ── The change ───────────────────────────────────────────────────────
    def snapshot(self, tree):
        shutil.rmtree(self.prev, ignore_errors=True)
        (self.prev / 'host').mkdir(parents=True)
        sync_tree_into(self.live, self.prev / 'tree')
        absent = []
        for dst in host_files(tree):
            live = self.root / dst.lstrip('/')
            if live.is_file():
                put(live, self.prev / 'host' / dst.lstrip('/'))
            else:
                absent.append(dst)
        (self.prev / 'absent.json').write_text(json.dumps(absent))

    def install(self, tree, everything=False):
        tree_changed, host_changed = sync_tree(tree, self.live), host_changes(tree, self.root)
        files = host_files(tree)
        if everything:
            tree_changed, host_changed = sorted(tree_files(tree, UNUSED | RUNTIME)), sorted(files)
        for dst in host_changed:
            live = self.root / dst.lstrip('/')
            put(files[dst], live, live.stat().st_mode & 0o777 if live.exists() else files[dst].stat().st_mode & 0o777)
        for cmd in plan_actions(tree, tree_changed, host_changed):
            log('  ' + ' '.join(cmd))
            run(*cmd)

    def undo(self):
        """Put back the snapshot: the tree, the host files, then every service step."""
        host = self.prev / 'host'
        changed = []
        for path in sorted(p for p in host.rglob('*') if p.is_file()):
            live = self.root / path.relative_to(host)
            if not live.is_file() or not filecmp.cmp(path, live, shallow=False):
                put(path, live)
                changed.append('/' + str(path.relative_to(host)))
        for dst in json.loads((self.prev / 'absent.json').read_text()):
            live = self.root / dst.lstrip('/')
            if live.exists():
                live.unlink()
                changed.append(dst)
        tree_changed = sync_tree(self.prev / 'tree', self.live)
        for cmd in plan_actions(self.live, tree_changed, changed):
            log('  undo: ' + ' '.join(cmd))
            p = run(*cmd, check=False)
            if p.returncode:
                log(f'  undo step exited {p.returncode}: {p.stdout.strip()[-300:]}')

    def agent_config(self):
        """The agent's own settings, written as the agent's account. Never fatal."""
        def agent(*cmd):
            p = run('runuser', '-u', 'aetherclaude', '--', 'env', 'HOME=/home/aetherclaude', *cmd, check=False)
            log(('  ' if p.returncode == 0 else '  WARNING: ') + p.stdout.strip()[-300:])
        py = str(self.live / '.venv/bin/python3')
        agent(py, '-B', str(self.live / 'bin/sync-claude-settings.py'))
        agent(py, '-B', str(self.live / 'bin/mcp-config-otel.py'))
        for f in sorted((self.live / 'config/claude/agents').glob('*.md')):
            agent('ln', '-sfnv', str(f), f'/home/aetherclaude/.claude/agents/{f.name}')

    def dependencies(self):
        """Node tracing packages and the code graph image, when their inputs change. Never fatal."""
        src, dst = self.live / 'config/node-otel', self.live / 'node-otel'
        lock = dst / 'package-lock.json'
        if not lock.is_file() or not filecmp.cmp(src / 'package-lock.json', lock, shallow=False):
            new = self.live / 'node-otel.new'
            shutil.rmtree(new, ignore_errors=True)
            shutil.copytree(src, new)
            p = run('npm', 'ci', '--ignore-scripts', '--omit=dev', '--no-audit', '--no-fund', '--loglevel=error',
                    '--cache', str(self.state / 'npm-cache'), cwd=new, check=False, timeout=600)
            if p.returncode == 0:
                old = self.state / 'node-otel.old'
                shutil.rmtree(old, ignore_errors=True)
                if dst.exists():
                    shutil.move(str(dst), str(old))
                new.rename(dst)
                log('  node-otel installed')
            else:
                shutil.rmtree(new, ignore_errors=True)
                log(f'  WARNING: node-otel install failed: {p.stdout.strip()[-300:]}')
        ctx, stamp = self.live / 'docker/codegraph', self.state / 'codegraph-image.sha256'
        digest = hashlib.sha256((ctx / 'Dockerfile.arch').read_bytes() + (ctx / 'codegraph-run.sh').read_bytes()).hexdigest()
        if not stamp.is_file() or stamp.read_text().strip() != digest:
            p = run('docker', 'build', '-q', '-t', 'aetherclaude-codegraph:arch', '-f', str(ctx / 'Dockerfile.arch'),
                    str(ctx), check=False, timeout=3600)
            if p.returncode == 0:
                stamp.write_text(digest + '\n')
                log('  code graph image rebuilt')
            else:
                log(f'  WARNING: code graph image build failed, keeping the previous one: {p.stdout.strip()[-300:]}')

    # ── Status, read by the dashboard ────────────────────────────────────
    def read_status(self):
        try:
            return json.loads((self.state / 'status.json').read_text())
        except (OSError, ValueError):
            return {}

    def write_status(self, **fields):
        status = {**self.read_status(), **fields, 'checked_at': int(time.time())}
        tmp = self.state / 'status.json.new'
        tmp.write_text(json.dumps(status) + '\n')
        tmp.chmod(0o644)
        os.replace(tmp, self.state / 'status.json')

    def deploy(self, dry_run=False, retry=False):
        live_rev = (self.live / 'REVISION').read_text().strip()
        sha = self.fetch()
        interrupted = self.pending.exists()
        if sha == live_rev and not interrupted:
            if not dry_run:
                self.write_status(state='current', live=live_rev, reason=None)
            log(f'current at {live_rev[:8]}')
            return 0
        if self.read_status().get('failed') == sha and not (retry or dry_run or interrupted):
            self.write_status()
            log(f'{sha[:8]} failed before; waiting for a new commit')
            return 0
        log(f'{live_rev[:8]} -> {sha[:8]}')
        try:
            self.verify(live_rev, sha)
            tree = self.extract(sha)
            tree_changed, removed = tree_changes(tree, self.live)
            host_changed = host_changes(tree, self.root)
            self.validate(tree, host_changed)
            self.test(tree)
            log('signature and tests OK')
            if dry_run:
                for name, items in (('changed', tree_changed), ('removed', removed), ('host', host_changed),
                                    ('run', [' '.join(c) for c in plan_actions(tree, tree_changed, host_changed)])):
                    log(f'{name}: {len(items)}' + ''.join(f'\n  {i}' for i in items))
                log(f'failing health checks now: {sorted(self.problems()) or "none"}')
                return 0
            self.wait_for_gap()
            before = self.problems()
            if before:
                log(f'already failing before the deploy: {sorted(before)}')
            if not interrupted:
                self.snapshot(tree)
            self.pending.write_text(sha + '\n')
            try:
                self.install(tree, everything=interrupted)
                new = self.new_problems(before)
                if new:
                    raise RuntimeError(f'health checks failed: {sorted(new)}')
            except Exception as e:
                log(f'undoing: {e}')
                self.undo()
                left = self.new_problems(before)
                self.pending.unlink()
                raise DeployError(f'{e}; previous version restored'
                                  + (f', still failing: {sorted(left)}' if left else ''))
            put_text(self.live / 'REVISION', sha + '\n')
            self.pending.unlink()
        except DeployError as e:
            log(f'FAILED {sha[:8]}: {e}')
            if not dry_run:
                self.write_status(state='failed', live=live_rev, failed=sha, reason=str(e)[:600])
            return 1
        self.write_status(state='current', live=sha, failed=None, reason=None, deployed_at=int(time.time()))
        log(f'deployed {sha[:8]}')
        self.agent_config()
        self.dependencies()
        return 0


def sync_tree_into(src, dst):
    dst.mkdir(parents=True)
    for rel, path in tree_files(src, RUNTIME).items():
        put(path, dst / rel)


def put_text(path, text):
    tmp = path.parent / f'.{path.name}.ac-deploy'
    tmp.write_text(text)
    tmp.chmod(0o644)
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--retry', action='store_true')
    ap.add_argument('--live', default='/srv/aetherclaude/repo')
    ap.add_argument('--state-dir', default='/srv/aetherclaude/deploy')
    args = ap.parse_args()
    os.umask(0o022)
    state = Path(args.state_dir)
    with open(state / 'lock', 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log('another deploy is running')
            return 0
        return Deployer(args.live, state).deploy(args.dry_run, args.retry)


if __name__ == '__main__':
    sys.exit(main())
