#!/usr/bin/env python3
"""Git helper for the AetherSDR installation, using short-lived App tokens."""
from pathlib import Path
import subprocess
import sys


def main():
    if sys.argv[1:] != ['get']:
        return
    request = {}
    for line in sys.stdin:
        line = line.rstrip('\r\n')
        if not line:
            break
        key, _, value = line.partition('=')
        request[key] = value
    if request.get('protocol') != 'https' or request.get('host') != 'github.com':
        return
    # The legacy Mac configuration can omit the path. On Linux we explicitly
    # configure credential.useHttpPath and require a repository match.
    path = request.get('path', '').lower()
    if path not in ('aethersdr/aethersdr', 'aethersdr/aethersdr.git'):
        if path or sys.platform != 'darwin':
            return
    issuer = Path(__file__).resolve().with_name('github-app-token.sh')
    result = subprocess.run([str(issuer), '--git-only'], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, text=True, timeout=40)
    token = result.stdout.strip()
    if result.returncode or not token or any(c.isspace() for c in token):
        sys.exit('GitHub App credential unavailable')
    print('protocol=https')
    print('host=github.com')
    print('username=x-access-token')
    print('password=' + token)


if __name__ == '__main__':
    main()
