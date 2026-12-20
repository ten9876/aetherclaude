"""Exercise real Git credential routing with a fake token issuer."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class GitCredential(unittest.TestCase):
    def test_routing(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            helper = d / 'git-credential-app-token.py'
            shutil.copy(Path(__file__).resolve().parents[1] / 'bin' / helper.name, helper)
            issuer = d / 'github-app-token.sh'
            issuer.write_text('#!/bin/sh\ntest "$1" = --git-only || exit 1\necho fixture\n')
            issuer.chmod(0o700)
            def fill(url):
                return subprocess.run(['git', '-c', 'credential.helper=' + str(helper),
                                       '-c', 'credential.useHttpPath=true', 'credential', 'fill'],
                                      input='url=' + url + '\n\n', cwd=tmp, text=True,
                                      capture_output=True, env=dict(PATH=os.environ['PATH'], HOME=tmp,
                                      GIT_CONFIG_NOSYSTEM='1', GIT_TERMINAL_PROMPT='0'))
            for path in ('aethersdr/AetherSDR.git', 'AetherSDR/AetherSDR'):
                self.assertIn('password=fixture', fill('https://github.com/' + path).stdout)
            for url in ('http://github.com/aethersdr/AetherSDR', 'https://github.com/other/repo',
                        'https://github.com.example/aethersdr/AetherSDR', 'https://github.com/aethersdr/AetherSDR2'):
                self.assertNotIn('password=', fill(url).stdout)
            if sys.platform == 'linux':
                self.assertNotIn('password=', fill('https://github.com').stdout)


if __name__ == '__main__':
    unittest.main()
