"""Accept one bounded job name from the local systemd socket."""
import re
import socket
import struct
import subprocess
import sys


def unit_for(key):
    if key == 'build':
        return 'ac-build.service'
    if re.fullmatch(r'global|(?:issue|pr|disc)-[1-9][0-9]{0,18}', key):
        return f'ac-run@{key}.service'
    raise ValueError('invalid job')


if __name__ == '__main__':
    with socket.socket(fileno=0) as client:
        _, uid, _ = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 965:
            sys.exit(1)
        client.settimeout(3)
        key = client.makefile('rb').readline(40)
        if not key.endswith(b'\n'):
            sys.exit(1)
        unit = unit_for(key[:-1].decode('ascii'))
        subprocess.run(['/usr/bin/systemctl', '--no-block', 'start', unit], check=True, timeout=8)
        client.sendall(b'queued\n')
