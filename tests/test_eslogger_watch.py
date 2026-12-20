"""Unit tests for tetragon-dashboard.py's eslogger watch.

Run: python3 tests/test_eslogger_watch.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: a refused Endpoint Security client, a respawn
loop, or an unloaded job is reported as a problem; a quiet, running job is
not, whether or not it logged anything.
"""
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_DASH_PATH = os.path.join(_HERE, '..', 'bin', 'tetragon-dashboard.py')

spec = importlib.util.spec_from_file_location('tetragon_dashboard', _DASH_PATH)
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)

_FAILED = []


def check(name, cond, detail=''):
    if not cond:
        _FAILED.append(f'{name}: {detail}')


def with_launchd(info):
    td._launchd_job = lambda job: dict(info)


REFUSED = ('eslogger error: Failed to create ES client: Not permitted to create an ES Client, '
           'responsible process needs TCC Full Disk Access authorization '
           '(ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED)')

# Healthy: loaded, runs unchanged, nothing logged.
with_launchd({'loaded': True, 'runs': '2', 'state': 'running', 'last_exit': '0'})
reason, info = td._eslogger_problem(2, [])
check('healthy', reason is None, reason)
check('healthy info', info.get('runs') == '2', info)

# Healthy with ordinary log lines (bridge startup banner).
reason, _ = td._eslogger_problem(2, ['Starting eslogger bridge for UID 965', 'Event types: exec, fork'])
check('banner only', reason is None, reason)

# First check after start: no previous run count, no refusal.
reason, _ = td._eslogger_problem(None, [])
check('first check', reason is None, reason)

# Refusal in the log is reported, even when launchd's count hasn't moved yet.
reason, _ = td._eslogger_problem(2, ['Starting eslogger bridge for UID 965', REFUSED])
check('refused', reason and 'Full Disk Access' in reason, reason)

# Respawn loop.
with_launchd({'loaded': True, 'runs': '127849', 'state': 'spawn scheduled', 'last_exit': '0'})
reason, _ = td._eslogger_problem(127843, [])
check('respawn loop', reason and 'respawned it 6 times' in reason, reason)

# Two respawns in a minute is under the threshold.
reason, _ = td._eslogger_problem(127847, [])
check('below respawn threshold', reason is None, reason)

# Job not loaded.
with_launchd({'loaded': False})
reason, _ = td._eslogger_problem(5, [])
check('not loaded', reason == 'launchd job is not loaded', reason)

# launchctl failing is logged and treated as no information, not a crash.
def boom(job):
    raise OSError('launchctl missing')
td._launchd_job = boom
reason, info = td._eslogger_problem(5, [])
check('launchctl error', reason == "service status unavailable" and info == {}, (reason, info))

if _FAILED:
    for f in _FAILED:
        print('FAIL', f)
    sys.exit(1)
print('ok: eslogger watch')
