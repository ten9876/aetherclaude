"""Unit tests for tetragon-dashboard.py's tracking-param redirect.

Run: python3 tests/test_strip_tracking.py
Exits non-zero on any failure with a one-line summary per case.

The invariant under test: a link shared on Facebook (?fbclid=…) or tagged
with utm_* and similar click IDs redirects to the same path with only those
params removed; any other query string is left exactly as it was.
"""
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_DASH_PATH = os.path.join(_HERE, '..', 'bin', 'tetragon-dashboard.py')

spec = importlib.util.spec_from_file_location('tetragon_dashboard', _DASH_PATH)
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)

FB = ('fbclid=IwY2xjawWLwp1leHRuA2FlbQIxMABwZG9mAWJyaWQRMUlGdEw2aDV0V0gwZVNtMm9z'
      'cnRjBmFwcF9pZBAyMjIwMzkxNzg4MjAwODkyAAEfh6gO1LjtW4q8sdVAIBRrmmzduBUKcapZ'
      'x8Vxamy2Tq8VSGD3iRRO_ciiU00_aem_-CWlgqpoOkeEA-fLCKODGw')

CASES = [
    ('/', None),
    ('/leaderboard', None),
    ('/?' + FB, '/'),
    ('/leaderboard?' + FB, '/leaderboard'),
    ('/leaderboard?tab=all&' + FB, '/leaderboard?tab=all'),
    ('/?utm_source=facebook&utm_medium=social&UTM_Campaign=x', '/'),
    ('/supply-chain?gclid=1&view=deps&msclkid=2', '/supply-chain?view=deps'),
    ('/api/events?since=10&limit=5', None),
    ('/api/events?since=10&', '/api/events?since=10'),
    ('/?', '/'),
    ('/codegraph?q=fbclid', None),
]

_FAILED = []
for path, want in CASES:
    got = td._strip_tracking(path)
    ok = got == want
    print(f"  {'ok  ' if ok else 'FAIL'} {path[:60]!r} -> {got!r}")
    if not ok:
        _FAILED.append(path)

if _FAILED:
    print(f"{len(_FAILED)} failed")
    sys.exit(1)
print('all passed')
