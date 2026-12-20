"""One pool of build job slots for the whole host (GNU make FIFO jobserver).

Ninja 1.13+ and make 4.4+ join when MAKEFLAGS names the FIFO. Every client also
runs one job without a slot. A killed client never returns its slots, so the
pool is set back to its full size whenever nobody else has the FIFO open.

  jobserver.py FIFO SLOTS
"""
import os
from pathlib import Path
import signal
import sys
import time

TICK_SECONDS = 15


def in_use(fd):
    """Whether another process holds the FIFO. Compared by inode, since
    sandboxed builds see it under their own mounts."""
    mine, me = os.fstat(fd), str(os.getpid())
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit() or proc.name == me:
            continue
        try:
            for entry in (proc / 'fd').iterdir():
                try:
                    other = entry.stat()
                except OSError:
                    continue
                if (other.st_dev, other.st_ino) == (mine.st_dev, mine.st_ino):
                    return True
        except OSError:
            continue
    return False


def refill(fd, slots):
    """Empty the FIFO and put back exactly slots tokens; return how many were there."""
    free = 0
    try:
        while data := os.read(fd, 4096):
            free += len(data)
    except BlockingIOError:
        pass
    os.write(fd, b'+' * slots)
    return free


def main(path, slots):
    Path(path).unlink(missing_ok=True)
    os.mkfifo(path)
    os.chmod(path, 0o660)
    fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
    refill(fd, slots)
    print(f'{slots} job slots at {path}', flush=True)
    while True:
        time.sleep(TICK_SECONDS)
        if not in_use(fd) and (free := refill(fd, slots)) != slots:
            print(f'pool set back to {slots} slots ({free} were free)', flush=True)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    main(sys.argv[1], int(sys.argv[2]))
