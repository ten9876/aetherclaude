"""Submit a build or orchestrator job without inheriting dashboard privileges."""
import socket


def request_job(key):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(12)
        client.connect('/run/ac-dispatch.sock')
        client.sendall(key.encode('ascii') + b'\n')
        if client.makefile('rb').readline(20) != b'queued\n':
            raise RuntimeError('job rejected')


if __name__ == '__main__':
    request_job('build')
    print('Build queued. Check systemctl status ac-build.service for progress.')
