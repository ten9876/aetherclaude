"""Linux deploy job: trust, file sync, service steps and undo, on temporary trees."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

BIN = Path(__file__).resolve().parents[1] / 'bin'


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), BIN / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ac = load('ac-deploy')
real_run = ac.run


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout.strip()


class Plan(unittest.TestCase):
    def steps(self, tree=(), host=()):
        return [' '.join(c) for c in ac.plan_actions(BIN.parent, list(tree), list(host))]

    def test_firewall_and_proxy_reload_only(self):
        steps = self.steps(host=['/etc/nftables.d/aetherclaude.nft', '/etc/tinyproxy/allowlist',
                                 '/etc/systemd/system/ac-firewall.service'])
        self.assertIn('systemctl reload ac-firewall.service', steps)
        self.assertIn('systemctl start --no-block ac-github-ranges.service', steps)
        self.assertIn('systemctl reload tinyproxy.service', steps)
        self.assertFalse([s for s in steps if 'restart' in s], steps)

    def test_dashboard_restarts_only_for_its_files(self):
        restart = 'systemctl try-restart ac-dashboard.service'
        for path in ('bin/tetragon-dashboard.py', 'bin/ci_diagnose.py', 'bin/ac_host.py', 'bin/contributor-points.py',
                     'config/host/linux.env'):
            self.assertIn(restart, self.steps(tree=[path]), path)
        self.assertEqual(self.steps(tree=['bin/run-agent.sh', 'skills/review-pr.md', 'README.md']), [])

    def test_units_are_never_enabled_or_started(self):
        units = [f'/etc/systemd/system/{p.name}' for p in (BIN.parent / 'config/systemd').glob('ac-*')]
        steps = self.steps(host=units)
        self.assertEqual(steps[0], 'systemctl daemon-reload')
        self.assertFalse([s for s in steps if 'enable' in s or 'systemctl start' in s], steps)
        for unit in ('ac-run@.service', 'ac-deploy.service', 'ac-cloudflared-shadow.service', 'ac-firewall.service'):
            self.assertNotIn(f'systemctl try-restart {unit}', steps)

    def test_every_mapped_file_exists(self):
        for src in ac.HOST_FILES:
            self.assertTrue((BIN.parent / src).is_file(), src)

    def test_signer(self):
        good = '[GNUPG:] GOODSIG AB x\n[GNUPG:] VALIDSIG SUB 2026 1 0 4 0 1 10 00 PRIMARY\n'
        self.assertEqual(ac.signer(good), 'PRIMARY')
        self.assertIsNone(ac.signer(good.replace('GOODSIG', 'EXPKEYSIG')))
        self.assertIsNone(ac.signer(good + '[GNUPG:] BADSIG AB x\n'))
        self.assertIsNone(ac.signer('error: no signature found'))


class Deploy(unittest.TestCase):
    """A signed upstream, a live tree and a host root, with the service calls recorded."""

    @classmethod
    def setUpClass(cls):
        cls.home = Path(tempfile.mkdtemp(prefix='acd'))
        (cls.home / 'gnupg').mkdir(mode=0o700)
        cls.env = {**os.environ, 'GNUPGHOME': str(cls.home / 'gnupg'), 'HOME': str(cls.home), 'GIT_CONFIG_NOSYSTEM': '1'}
        cls.env.pop('GIT_DIR', None)
        cls.keys = []
        for who in ('trusted', 'other'):
            sh('gpg', '--batch', '--passphrase', '', '--quick-gen-key', f'{who}@test', 'ed25519', 'sign', env=cls.env)
            out = sh('gpg', '--with-colons', '--list-keys', f'{who}@test', env=cls.env)
            cls.keys.append(next(l.split(':')[9] for l in out.splitlines() if l.startswith('fpr')))

    @classmethod
    def tearDownClass(cls):
        subprocess.run(['gpgconf', '--kill', 'all'], env=cls.env, capture_output=True)
        shutil.rmtree(cls.home, ignore_errors=True)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=self.home))
        self.up, self.live, self.root = self.tmp / 'up', self.tmp / 'live', self.tmp / 'root'
        sh('git', 'init', '-q', '-b', 'main', str(self.up), env=self.env)
        self.first = self.commit({'bin/tetragon-dashboard.py': 'v1', 'bin/old.sh': 'x', 'docs/a.md': 'd',
                                  'config/nftables/aetherclaude.nft': 'rules 1'})
        for rel, text in {'bin/tetragon-dashboard.py': 'v1', 'bin/old.sh': 'x', 'REVISION': self.first,
                          'config/nftables/aetherclaude.nft': 'rules 1', 'models/big': 'model'}.items():
            self.file(self.live / rel, text)
        self.nft = self.root / 'etc/nftables.d/aetherclaude.nft'
        self.file(self.nft, 'rules 1')
        state = self.tmp / 'state'
        state.mkdir()
        (state / 'gnupg').symlink_to(self.home / 'gnupg')
        self.d = ac.Deployer(self.live, state, self.root, str(self.up), {self.keys[0]})
        self.calls, self.health = [], [set()]
        for name in ('test', 'validate', 'wait_for_gap', 'agent_config', 'dependencies'):
            setattr(self.d, name, mock.Mock())
        self.d.problems = lambda: self.health.pop(0) if len(self.health) > 1 else self.health[0]
        self.d.new_problems = lambda before: self.d.problems() - before
        patch = mock.patch.object(ac, 'run', self.fake_run)
        patch.start()
        self.addCleanup(patch.stop)

    def fake_run(self, *cmd, **kw):
        if cmd[0] in ('git', 'tar'):
            return real_run(*cmd, **kw)
        self.calls.append(' '.join(cmd))
        return subprocess.CompletedProcess(cmd, 0, '')

    def file(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o644)

    def commit(self, files, key=0, remove=()):
        for rel, text in files.items():
            self.file(self.up / rel, text)
        for rel in remove:
            (self.up / rel).unlink()
        sh('git', '-C', str(self.up), 'add', '-A', env=self.env)
        sign = ['-c', 'commit.gpgsign=false'] if key is None else ['-c', f'user.signingkey={self.keys[key]}']
        sh('git', '-C', str(self.up), '-c', 'user.name=t', '-c', 'user.email=t@test', *sign,
           'commit', '-q', '-m', 'c', *([] if key is None else ['-S']), env=self.env)
        return sh('git', '-C', str(self.up), 'rev-parse', 'HEAD', env=self.env)

    def revision(self):
        return (self.live / 'REVISION').read_text().strip()

    def test_deploys_a_signed_commit(self):
        sha = self.commit({'bin/tetragon-dashboard.py': 'v2', 'bin/new.sh': 'n',
                           'config/nftables/aetherclaude.nft': 'rules 2'}, remove=['bin/old.sh'])
        self.assertEqual(self.d.deploy(), 0)
        self.assertEqual(self.revision(), sha)
        self.assertEqual((self.live / 'bin/tetragon-dashboard.py').read_text(), 'v2')
        self.assertTrue((self.live / 'bin/new.sh').exists() and (self.live / 'models/big').exists())
        self.assertFalse((self.live / 'bin/old.sh').exists() or (self.live / 'docs').exists())
        self.assertEqual(self.nft.read_text(), 'rules 2')
        self.assertIn('systemctl reload ac-firewall.service', self.calls)
        self.assertEqual(self.d.read_status()['state'], 'current')
        self.calls.clear()
        self.assertEqual(self.d.deploy(), 0)
        self.assertEqual(self.calls, [])

    def refused(self, reason):
        self.assertEqual(self.d.deploy(), 1)
        self.assertEqual((self.revision(), self.calls), (self.first, []))
        self.assertEqual((self.live / 'bin/tetragon-dashboard.py').read_text(), 'v1')
        self.assertIn(reason, self.d.read_status()['reason'])

    def test_refuses_other_key_and_unsigned(self):
        for key in (1, None):
            self.commit({'bin/tetragon-dashboard.py': f'bad {key}'}, key=key)
            self.refused('not signed by an accepted key')

    def test_refuses_rewritten_history(self):
        sh('git', '-C', str(self.up), 'checkout', '-q', '--orphan', 'new', env=self.env)
        self.commit({'bin/tetragon-dashboard.py': 'v9'})
        sh('git', '-C', str(self.up), 'branch', '-M', 'new', 'main', env=self.env)
        self.refused('does not descend')

    def test_failed_tests_change_nothing_and_are_not_retried(self):
        self.commit({'bin/tetragon-dashboard.py': 'v2'})
        self.d.test.side_effect = ac.DeployError('tests failed: x')
        self.refused('tests failed')
        self.d.test.reset_mock()
        self.assertEqual(self.d.deploy(), 0)
        self.d.test.assert_not_called()

    def test_failed_health_check_restores_everything(self):
        self.commit({'bin/tetragon-dashboard.py': 'v2', 'bin/new.sh': 'n', 'config/nftables/aetherclaude.nft': 'rules 2',
                     'config/systemd/ac-new.service': 'u'}, remove=['bin/old.sh'])
        self.health = [{'known'}, {'known', 'dashboard page'}, {'known'}]
        self.assertEqual(self.d.deploy(), 1)
        self.assertEqual(self.revision(), self.first)
        self.assertEqual((self.live / 'bin/tetragon-dashboard.py').read_text(), 'v1')
        self.assertTrue((self.live / 'bin/old.sh').exists() and (self.live / 'models/big').exists())
        self.assertFalse((self.live / 'bin/new.sh').exists())
        self.assertEqual(self.nft.read_text(), 'rules 1')
        self.assertFalse((self.root / 'etc/systemd/system/ac-new.service').exists())
        self.assertEqual(self.calls.count('systemctl daemon-reload'), 2)
        self.assertEqual(self.calls.count('systemctl reload ac-firewall.service'), 2)
        self.assertEqual(self.calls.count('systemctl try-restart ac-dashboard.service'), 2)
        self.assertIn('previous version restored', self.d.read_status()['reason'])
        self.assertFalse(self.d.pending.exists())

    def test_interrupted_deploy_repeats_every_step(self):
        sha = self.commit({'config/nftables/aetherclaude.nft': 'rules 2'})
        self.nft.write_text('rules 2')
        self.d.pending.write_text(sha)
        self.assertEqual(self.d.deploy(), 0)
        self.assertIn('systemctl reload ac-firewall.service', self.calls)
        self.assertEqual(self.revision(), sha)
        self.assertFalse(self.d.pending.exists())

    def test_dry_run_changes_nothing(self):
        self.commit({'bin/tetragon-dashboard.py': 'v2'})
        self.assertEqual(self.d.deploy(dry_run=True), 0)
        self.assertEqual((self.revision(), self.calls, self.d.read_status()), (self.first, [], {}))


class Watch(unittest.TestCase):
    def test_alert_conditions(self):
        problem = load('tetragon-dashboard')._deploy_problem
        self.assertIsNone(problem({}, 1e6))
        self.assertIsNone(problem({'state': 'current', 'checked_at': 1e6 - 60}, 1e6))
        self.assertEqual(problem({'state': 'current', 'checked_at': 1e6 - 90000}, 1e6)[0], 'stale')
        self.assertIn('tests', problem({'state': 'failed', 'failed': 'abc', 'reason': 'tests', 'checked_at': 1e6}, 1e6)[1])


if __name__ == '__main__':
    unittest.main()
