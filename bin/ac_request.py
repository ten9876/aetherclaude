"""Submit a build or orchestrator job without inheriting dashboard privileges."""
import socket


def send(request):
    """Send one request line to the dispatcher and return its reply word."""
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(12)
        client.connect('/run/ac-dispatch.sock')
        client.sendall(request.encode('ascii') + b'\n')
        return client.makefile('rb').readline(8192).decode('ascii').strip()


def request_job(key):
    if send(key) != 'queued':
        raise RuntimeError('job rejected')


if __name__ == '__main__':
    request_job('build')
    print('Build queued. Check systemctl status ac-build.service for progress.')
