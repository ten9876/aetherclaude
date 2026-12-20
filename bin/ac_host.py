"""Host paths shared with the shell entry points in ac-host.sh."""
from pathlib import Path
import sys


def load_host(platform):
    name = {'darwin': 'macos', 'linux': 'linux'}[platform]
    path = Path(__file__).resolve().parents[1] / 'config' / 'host' / f'{name}.env'
    return dict(line.split('=', 1) for line in path.read_text().splitlines()
                if line and not line.startswith('#'))


HOST = load_host(sys.platform)
