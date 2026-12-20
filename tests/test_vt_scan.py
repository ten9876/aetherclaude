"""bin/run-vt-scan.sh hands the VirusTotal key from .env to the scanner.

Run: python3 tests/test_vt_scan.py
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

BIN = Path(__file__).resolve().parents[1] / 'bin'
SCANNER = '''#!/bin/sh
[ "$VIRUSTOTAL_API_KEY" = test-key ] || { echo "no key" >&2; exit 1; }
echo '{"scan_results": [{"is_safe": true}]}'
'''


class VtScan(unittest.TestCase):
    def scan(self, env_file):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ('bin', 'home', 'logs', 'venv/bin'):
                (root / name).mkdir(parents=True)
            shutil.copy(BIN / 'run-vt-scan.sh', root / 'bin')
            (root / 'bin/ac-host.sh').write_text(
                f'AC_BIN={root}/bin AC_ROOT={root} AC_HOME={root}/home AC_LOGS={root}/logs\n'
                f'AC_SCANNER_VENV={root}/venv TOOL_BASH={shutil.which("bash")}\n')
            (root / 'home/.env').write_text(env_file)
            (root / 'venv/bin/python').write_text(SCANNER)
            (root / 'venv/bin/python').chmod(0o755)
            env = {k: v for k, v in os.environ.items() if k != 'VIRUSTOTAL_API_KEY'}
            done = subprocess.run(['bash', str(root / 'bin/run-vt-scan.sh')], env=env, capture_output=True, text=True)
            return done.returncode, (root / 'logs/orchestrator.log').read_text()

    def test_key_reaches_the_scanner(self):
        code, log = self.scan('VIRUSTOTAL_API_KEY=test-key\n')
        self.assertEqual(code, 0, log)
        self.assertIn('VT Scan: 1 safe, 0 threats', log)

    def test_missing_key_fails(self):
        code, log = self.scan('')
        self.assertEqual(code, 1)
        self.assertIn('VT Scan: failed', log)


if __name__ == '__main__':
    unittest.main()
