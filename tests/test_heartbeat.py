"""Run the real heartbeat loop with a disposable idle process and an old transcript."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


class Heartbeat(unittest.TestCase):
    def test_stale(self):
        bindir = Path(__file__).resolve().parents[1] / 'bin'
        source = (bindir / 'run-agent.sh').read_text()
        start = source.index('            while kill -0 "$claude_pid"', source.index('local hb_start='))
        loop = source[start:source.index('        ) &', start)]
        with tempfile.TemporaryDirectory() as tmp:
            transcript = Path(tmp, 'stale.jsonl')
            transcript.touch()
            os.utime(transcript, (1000000000, 1000000000))
            script = r'''
source ./ac-host.sh
session_dir=$1
claude_session_id=stale
hb_start=$(($(date +%s) - 120))
CLAUDE_HARD_CEILING=600
CLAUDE_MAX_IDLE=90
log() { echo "$1"; }
sleep() { :; }
watch() {
''' + loop + r'''
}
command sleep 4 &
claude_pid=$!
watch
wait "$claude_pid"
'''
            result = subprocess.run(['bash', '-c', script, 'test', tmp], cwd=bindir,
                                    text=True, capture_output=True, timeout=8)
            self.assertIn('STALE:', result.stdout)
            self.assertIn(result.returncode, (143, 137))


if __name__ == '__main__':
    unittest.main()
