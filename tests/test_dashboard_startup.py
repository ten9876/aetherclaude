"""The dashboard sets up request tracing before it starts any thread.

Run: python3 tests/test_dashboard_startup.py
Threads that import the same packages at the same time can deadlock the
import, which would leave tracing off until the next restart.
"""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location(
    'tetragon_dashboard', Path(__file__).resolve().parents[1] / 'bin' / 'tetragon-dashboard.py')
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)


class Startup(unittest.TestCase):
    def test_tracing_comes_before_threads(self):
        order = []
        quiet = ('init_db', 'init_eslogger_db', 'migrate_eslogger_rows', 'load_memory_buffer', '_DashboardServer', 'print')
        with contextlib_all([mock.patch.object(td, name, create=True, return_value=0 if 'migrate' in name else mock.DEFAULT)
                             for name in quiet]
                            + [mock.patch.object(td, '_init_dashboard_tracing', lambda: order.append('tracing')),
                               mock.patch.object(td.threading, 'Thread', lambda **k: order.append('thread') or mock.Mock()),
                               mock.patch('sys.argv', ['dashboard'])]):
            td.main()
        self.assertEqual(order.count('tracing'), 1)
        self.assertIn('thread', order)
        self.assertEqual(order[0], 'tracing')


def contextlib_all(patches):
    import contextlib
    stack = contextlib.ExitStack()
    for patch in patches:
        stack.enter_context(patch)
    return stack


if __name__ == '__main__':
    unittest.main()
