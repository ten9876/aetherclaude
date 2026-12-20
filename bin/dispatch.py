"""Accept one bounded job request from the local systemd socket. Runs as root.

A request is a job name, or "batch-triage <PIN>". The PIN is checked here, so
the account that sends requests can neither read its hash nor start a batch
without it. Wrong PINs lock the check for everyone for LOCK_SECONDS.

  sudo python3 -I /usr/local/lib/aetherclaude/dispatch.py --set-pin
"""
import fcntl
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

PIN_FILE = Path('/etc/aetherclaude/dashboard-pin')
STATE_DIR = Path('/var/lib/ac-dispatch')
BATCH_UNIT = 'ac-task@batch-triage.service'
PIN = re.compile(r'[0-9]{6,12}')
MAX_WRONG = 5
LOCK_SECONDS = 15 * 60


def unit_for(key):
    if key == 'build':
        return 'ac-build.service'
    if re.fullmatch(r'global|(?:issue|pr|disc)-[1-9][0-9]{0,18}', key):
        return f'ac-run@{key}.service'
    raise ValueError('invalid job')


def pin_hash(pin, salt):
    return hashlib.scrypt(pin.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def replace(path, text):
    tmp = path.with_name(path.name + '.new')
    tmp.unlink(missing_ok=True)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
        f.write(text)
    os.replace(tmp, path)


def check_pin(pin, now):
    """'ok', 'wrong-pin', 'locked' or 'no-pin'. An attempt is counted before it is checked."""
    with open(STATE_DIR / 'pin.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not PIN_FILE.exists():
            return 'no-pin'
        state_file = STATE_DIR / 'pin.json'
        state = json.loads(state_file.read_text()) if state_file.exists() else {'wrong': 0, 'until': 0}
        if now < state['until']:
            return 'locked'
        wrong = state['wrong'] + 1
        replace(state_file, json.dumps({'wrong': 0, 'until': now + LOCK_SECONDS} if wrong >= MAX_WRONG
                                       else {'wrong': wrong, 'until': 0}))
        salt, want = PIN_FILE.read_text().split()
        if not PIN.fullmatch(pin) or not hmac.compare_digest(pin_hash(pin, bytes.fromhex(salt)), want):
            return 'wrong-pin'
        replace(state_file, json.dumps({'wrong': 0, 'until': 0}))
        return 'ok'


def start(unit):
    subprocess.run(['/usr/bin/systemctl', '--no-block', 'start', unit], check=True, timeout=8)


def handle(request, now):
    """Start what the request names and return the reply word."""
    job, _, pin = request.partition(' ')
    if job != 'batch-triage':
        start(unit_for(request))
        return 'queued'
    result = check_pin(pin, now)
    if result != 'ok':
        return result
    state = subprocess.run(['/usr/bin/systemctl', 'show', BATCH_UNIT, '-p', 'ActiveState', '--value'],
                           capture_output=True, text=True, check=True, timeout=8).stdout.strip()
    if state not in ('inactive', 'failed'):
        return 'running'
    start(BATCH_UNIT)
    return 'queued'


def set_pin():
    pin = getpass.getpass('New dashboard PIN (6 to 12 digits): ')
    if not PIN.fullmatch(pin):
        sys.exit('The PIN must be 6 to 12 digits. Nothing was changed.')
    if getpass.getpass('Again: ') != pin:
        sys.exit('The PINs differ. Nothing was changed.')
    salt = os.urandom(16)
    replace(PIN_FILE, f'{salt.hex()} {pin_hash(pin, salt)}\n')
    (STATE_DIR / 'pin.json').unlink(missing_ok=True)
    print('PIN saved.')


if __name__ == '__main__':
    if sys.argv[1:] == ['--set-pin']:
        set_pin()
        sys.exit()
    with socket.socket(fileno=0) as client:
        _, uid, _ = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 965:
            sys.exit(1)
        client.settimeout(3)
        key = client.makefile('rb').readline(40)
        if not key.endswith(b'\n'):
            sys.exit(1)
        client.sendall(handle(key[:-1].decode('ascii'), int(time.time())).encode() + b'\n')
