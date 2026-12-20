"""Exercise the signed webhook boundary without starting a server or jobs."""
import hmac
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

path = Path(__file__).resolve().parents[1] / 'bin/tetragon-dashboard.py'
spec = importlib.util.spec_from_file_location('dashboard', path)
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)


class RepositoryFilter(unittest.TestCase):
    def post(self, repository, key=b'test', shadow=False):
        handler = object.__new__(td.H)
        handler.path = '/webhook'
        body = json.dumps({'repository': repository}).encode()
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        handler.headers = {'Content-Length': str(len(body)), 'X-GitHub-Event': 'workflow_job',
                           'X-Hub-Signature-256': 'sha256=' + hmac.digest(key, body, 'sha256').hex()}
        handler.send_response = handler.send_error = Mock()
        handler.end_headers = Mock()
        with patch.object(td, 'WEBHOOK_SECRET', 'test'), patch.object(td, 'SHADOW', shadow, create=True), \
                patch.object(td, 'active_jobs_webhook') as record:
            handler.do_POST()
            return handler.send_response.call_args.args[0], record.call_count

    def test_repository(self):
        self.assertEqual(self.post({'full_name': td.MAIN_CI_REPO.lower()}), (200, 1))
        self.assertEqual(self.post({'full_name': 'other/repo'}), (204, 0))
        self.assertEqual(self.post(None), (204, 0))
        self.assertEqual(self.post({'full_name': None}), (204, 0))
        self.assertEqual(self.post({'full_name': 'other/repo'}, b'wrong'), (401, 0))

    @unittest.skipUnless(hasattr(td, 'SHADOW'), 'Linux shadow mode')
    def test_shadow(self):
        self.assertEqual(self.post({'full_name': td.MAIN_CI_REPO}, shadow=True), (503, 0))


if __name__ == '__main__':
    unittest.main()
