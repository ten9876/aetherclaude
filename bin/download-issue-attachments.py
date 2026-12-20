#!/usr/bin/env python3
"""Download the files attached to a GitHub issue so the agent can read them.

The agent has no web access of its own. This fetches every GitHub-hosted
attachment named in the issue body and its comments into <dest_dir>, and
unpacks text files and images from zip archives. It prints one
"<local_path><TAB><url>" line per file; notes go to stderr.

Image links in issue text redirect to a storage host that the agent's proxy
does not allow. The API's rendered HTML carries a short-lived signed link to
the same image on githubusercontent.com, so images are fetched from there.
The token is sent to api.github.com only, and signed links are never printed.

Usage:  echo "$TOKEN" | download-issue-attachments.py <dest_dir> <owner/repo> <issue>

Exits 0 after a usage check: a missing attachment must not stop a run.
"""
import hashlib
import html
import json
from pathlib import Path
import re
import sys
import time
import urllib.parse
import urllib.request
import zipfile

API = 'https://api.github.com'
END = r'[^\s)\]"<>\x60]+'
PATTERNS = re.compile('|'.join((
    rf'https://github\.com/user-attachments/(?:assets|files)/{END}',
    rf'https://user-images\.githubusercontent\.com/{END}',
    rf'https://github\.com/[\w.-]+/[\w.-]+/files/{END}')))
SIGNED = re.compile(r'https://private-user-images\.githubusercontent\.com/[^\s"<>]+')
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
IMAGES = {'.png', '.jpg', '.jpeg', '.gif', '.webp'}
TEXT = {'.log', '.txt', '.json', '.ini', '.cfg', '.conf', '.xml', '.csv', '.md', '.yaml', '.yml'}
SKIPPED = {'.mp4', '.mov', '.webm'}       # the agent cannot view video
MAX_FILES = 25
MAX_BYTES = 25 * 1024 * 1024              # per download, and per unpacked file
MAX_UNPACKED = 60 * 1024 * 1024           # per archive
TIMEOUT = 30
TIME_BUDGET = 180


def note(message):
    print(f'  attachments: {message}', file=sys.stderr)


def read_limited(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f'larger than {limit} bytes')
    return data


def get(url, headers=None):
    request = urllib.request.Request(url, headers={'User-Agent': 'aetherclaude', **(headers or {})})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return read_limited(response, MAX_BYTES)


def issue_texts(repo, issue, token):
    """The issue and its comments: [(markdown, rendered html)]."""
    headers = {'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github.full+json'}
    base = f'{API}/repos/{repo}/issues/{issue}'
    items = [json.loads(get(base, headers))] + json.loads(get(f'{base}/comments?per_page=100', headers))
    return [(i.get('body') or '', i.get('body_html') or '') for i in items]


def find(texts):
    """[(url in the text, url to download)], first mention first."""
    signed = {}
    for _, rendered in texts:
        for url in map(html.unescape, SIGNED.findall(rendered)):
            for uuid in UUID.findall(urllib.parse.urlparse(url).path):
                signed.setdefault(uuid, url)
    found = {}
    for body, _ in texts:
        for url in PATTERNS.findall(body):
            url = url.rstrip('.,;:')
            uuid = UUID.search(url) if '/user-attachments/assets/' in url else None
            found.setdefault(url, signed.get(uuid.group(), url) if uuid else url)
    return list(found.items())


def extension(url):
    ext = Path(urllib.parse.urlparse(url).path).suffix.lower()
    return ext if re.fullmatch(r'\.[a-z0-9]{1,8}', ext) else '.bin'


def unpack(archive, dest):
    """Text files and images from a zip, flattened into dest under safe names."""
    files, total = [], 0
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            name = re.sub(r'[^\w.-]', '_', info.filename.replace('\\', '/').split('/')[-1]).lstrip('.')
            if info.is_dir() or Path(name).suffix.lower() not in TEXT | IMAGES:
                continue
            if len(files) >= MAX_FILES:
                note(f'{archive.name}: only the first {MAX_FILES} files were unpacked')
                break
            try:
                with z.open(info) as member:
                    data = read_limited(member, min(MAX_BYTES, MAX_UNPACKED - total))
                dest.mkdir(exist_ok=True)
                path = dest / name
                if path.exists():
                    path = dest / f'{len(files)}-{name}'
                path.write_bytes(data)
            except Exception as e:
                note(f'{archive.name}: skipped {name[:80]} ({e})')
                continue
            total += len(data)
            files.append(path)
    return files


def main(argv):
    if len(argv) != 4 or not re.fullmatch(r'[\w.-]+/[\w.-]+', argv[2]) or not argv[3].isdecimal():
        print('usage: download-issue-attachments.py <dest_dir> <owner/repo> <issue>', file=sys.stderr)
        return 2
    dest, token, start = Path(argv[1]), sys.stdin.readline().strip(), time.monotonic()
    try:
        links = find(issue_texts(argv[2], argv[3], token))
    except Exception as e:
        note(f'could not read issue #{argv[3]}: {e}')
        return 0
    if len(links) > MAX_FILES:
        note(f'{len(links)} attachments; fetching the first {MAX_FILES}')
    for url, source in links[:MAX_FILES]:
        ext = extension(source)
        if ext in SKIPPED:
            note(f'skipped video {url}')
            continue
        if time.monotonic() - start > TIME_BUDGET:
            note('out of time; the remaining attachments were not fetched')
            break
        path = dest / f'attachment-{hashlib.sha256(url.encode()).hexdigest()[:8]}{ext}'
        try:
            data = get(source)
            dest.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            files = unpack(path, path.with_suffix('')) if ext == '.zip' else []
        except Exception as e:
            note(f'failed {url}: {e}')
            continue
        for f in files or [path]:
            print(f'{f}\t{url}')
        note(f'ok {path.name} ({len(data)} bytes, {len(files)} unpacked) <- {url}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
