"""Issue attachments: link discovery, downloads, unpacking and the prompt section, offline."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

BIN = Path(__file__).resolve().parents[1] / 'bin'
spec = importlib.util.spec_from_file_location('attachments', BIN / 'download-issue-attachments.py')
att = importlib.util.module_from_spec(spec)
spec.loader.exec_module(att)

U1, U2 = 'd0dea801-6e10-45ad-9818-84590e0f3f1f', '897a6fef-6725-409f-a99c-2cd1d9a8150b'
IMAGE = f'https://github.com/user-attachments/assets/{U1}'
VIDEO = f'https://github.com/user-attachments/assets/{U2}'
FILES = 'https://github.com/user-attachments/files'
BUNDLE = f'{FILES}/36/support-bundle.zip'
SIGNED = 'https://private-user-images.githubusercontent.com/1/2-'


def bundle(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()


class Attachments(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest = Path(tmp.name) / 'out'
        self.requests, self.web = [], {}

    def get(self, url, headers=None):
        self.requests.append((url, headers))
        if url not in self.web:
            raise OSError('404')
        return self.web[url]

    def run_main(self, body, rendered, comments=()):
        base = f'{att.API}/repos/o/r/issues/7'
        self.web[base] = json.dumps({'body': body, 'body_html': rendered}).encode()
        self.web[f'{base}/comments?per_page=100'] = json.dumps(list(comments)).encode()
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(att, 'get', self.get), mock.patch('sys.stdin', io.StringIO('tok\n')), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(att.main(['x', str(self.dest), 'o/r', '7']), 0)
        self.err = err.getvalue()
        return [line.split('\t') for line in out.getvalue().splitlines()]

    def test_image_uses_the_signed_link_and_keeps_it_private(self):
        self.web[f'{SIGNED}{U1}.jpg?jwt=a&x=b'] = b'jpeg'
        rows = self.run_main(f'![shot]({IMAGE}) and {IMAGE}', f'<img src="{SIGNED}{U1}.jpg?jwt=a&amp;x=b">')
        self.assertEqual([r[1] for r in rows], [IMAGE])
        self.assertTrue(rows[0][0].endswith('.jpg'))
        self.assertEqual(Path(rows[0][0]).read_bytes(), b'jpeg')
        self.assertNotIn('jwt', str(rows) + self.err)

    def test_token_goes_to_the_api_only(self):
        self.web[BUNDLE] = bundle({'a.log': 'x'})
        self.run_main(BUNDLE, '')
        self.assertEqual(len(self.requests), 3)
        for url, headers in self.requests:
            self.assertEqual('tok' in str(headers), url.startswith(att.API + '/'), url)

    def test_zip_from_a_comment_is_unpacked_safely(self):
        self.web[BUNDLE] = bundle({'logs/a.log': 'one', '../../a.log': 'two', 'run.sh': 'no', '.hidden.txt': 'h'})
        rows = self.run_main('no files', '', [{'body': f'[bundle]({BUNDLE})', 'body_html': ''}])
        self.assertEqual(sorted(Path(r[0]).name for r in rows), ['1-a.log', 'a.log', 'hidden.txt'])
        for path, _ in rows:
            self.assertEqual(Path(path).resolve().parent.parent, self.dest.resolve())

    def test_limits_and_failures_do_not_stop_the_rest(self):
        self.web.update({f'{FILES}/1/big.zip': bundle({'big.log': 'x' * 5000, 'ok.txt': 'ok'}),
                         f'{FILES}/2/bad.zip': b'not a zip', BUNDLE: bundle({'a.log': 'x'})})
        with mock.patch.object(att, 'MAX_BYTES', 1000):
            rows = self.run_main(f'{FILES}/1/big.zip {FILES}/2/bad.zip {BUNDLE} {FILES}/3/gone.txt {VIDEO}',
                                 f'<video src="{SIGNED}{U2}.mp4?jwt=z">')
        self.assertEqual(sorted(Path(r[0]).name for r in rows), ['a.log', 'ok.txt'])
        self.assertIn('skipped video', self.err)
        self.assertFalse([u for u, _ in self.requests if u.startswith(SIGNED)])

    def test_unreadable_issue_is_not_fatal(self):
        with mock.patch.object(att, 'get', self.get), mock.patch('sys.stdin', io.StringIO('tok\n')), \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(att.main(['x', str(self.dest), 'o/r', '7']), 0)

    def test_read_limit(self):
        self.assertEqual(att.read_limited(io.BytesIO(b'abc'), 3), b'abc')
        with self.assertRaises(ValueError):
            att.read_limited(io.BytesIO(b'abcd'), 3)

    def test_other_hosts_are_ignored(self):
        self.assertEqual(att.find([('https://evil.example/user-attachments/files/1/a.zip '
                                    'https://github.com.evil.example/user-attachments/files/1/a.zip', '')]), [])


class PromptSection(unittest.TestCase):
    """prepare_attachments from run-agent.sh, under the script's own shell options."""

    def call(self, helper):
        script = (BIN / 'run-agent.sh').read_text()
        function = script[script.index('prepare_attachments() {'):script.index('# --- Label management helpers ---')]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'download-issue-attachments.py').write_text(helper)
            env = {'PATH': os.environ['PATH'], 'TMPDIR': tmp, 'AC_BIN': tmp, 'LOGDIR': tmp, 'REPO': 'o/r',
                   'TOOL_PYTHON': sys.executable}
            out = subprocess.run(['bash', '-c', f'set -euo pipefail\n{function}\nprepare_attachments 7 tok'],
                                 env=env, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            return out.stdout, [p.name for p in Path(tmp).glob('attachments-7.*')]

    def test_section_lists_downloaded_files(self):
        out, dirs = self.call('import sys; assert sys.stdin.read() == "tok\\n"; print(sys.argv[1] + "/a.log\\thttps://u")')
        self.assertIn('/attachments-7.', out)
        self.assertIn('← https://u', out)
        self.assertEqual(len(dirs), 1)

    def test_nothing_to_show(self):
        for helper in ('', 'raise SystemExit(3)'):
            self.assertEqual(self.call(helper), ('', []))


if __name__ == '__main__':
    unittest.main()
