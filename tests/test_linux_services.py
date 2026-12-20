"""Linux telemetry and job boundaries, using no system services."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bin'))


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'bin' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bridge = load('linux-bridge')
dispatch = load('dispatch')


class LinuxServices(unittest.TestCase):
    def test_process(self):
        proc = {'uid': 965, 'pid': 203, 'binary': '/bin/bash', 'arguments': 'secret'}
        record = {'time': '2026-12-19T09:10:11Z', 'process_exec': {'process': proc}}
        event = bridge.process_event(record)
        self.assertEqual(event['time'], '2026-12-19T09:10:11.000Z')
        self.assertEqual(event['source'], 'eslogger')
        self.assertNotIn('secret', repr(event))
        self.assertNotIn('trace_id', event)
        proc['uid'] = 0
        self.assertIsNone(bridge.process_event(record))

    def test_network(self):
        log = 'ac-drop DST=192.0.2.1 PROTO=TCP DPT=443 UID=965'
        self.assertEqual(bridge.network_event(log)['source'], 'pf')
        self.assertIsNone(bridge.network_event(log.replace('965', '966')))

    def test_firewall(self):
        objects = [{'counter': {'name': 'blocked', 'packets': 2}},
                   {'chain': {'name': 'output', 'hook': 'output'}},
                   {'rule': {'chain': 'output', 'expr': [
                       {'match': {'op': '==', 'left': {'meta': {'key': 'skuid'}}, 'right': 965}},
                       {'jump': {'target': 'agent'}}]}},
                   {'rule': {'chain': 'agent', 'expr': [{'counter': 'blocked'}, {'drop': None}]}}]
        self.assertEqual(bridge.verified_count({'nftables': objects}), 2)
        for index in range(4):
            with self.assertRaises((ValueError, StopIteration)):
                bridge.verified_count({'nftables': objects[:index] + objects[index+1:]})

    def test_dispatch(self):
        self.assertEqual(dispatch.unit_for('pr-42'), 'ac-run@pr-42.service')
        self.assertEqual(dispatch.unit_for('build'), 'ac-build.service')
        for key in ['pr-0', 'global.service', 'build\n', '../foo', '--help', 'issue-2 other', 'pr-٣']:
            with self.assertRaises(ValueError):
                dispatch.unit_for(key)


class BatchTriagePin(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.started, self.active = [], 'inactive'
        for name, value in {'PIN_FILE': Path(tmp.name, 'pin'), 'STATE_DIR': Path(tmp.name),
                            'start': self.started.append}.items():
            patch = mock.patch.object(dispatch, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(dispatch.subprocess, 'run', lambda *a, **k: mock.Mock(stdout=self.active + '\n'))
        patch.start()
        self.addCleanup(patch.stop)

    def set_pin(self, *typed):
        with mock.patch.object(dispatch.getpass, 'getpass', side_effect=typed), \
             contextlib.redirect_stdout(io.StringIO()):
            dispatch.set_pin()

    def test_start_needs_the_pin(self):
        self.assertEqual(dispatch.handle('batch-triage 123456', 0), 'no-pin')
        self.set_pin('123456', '123456')
        self.assertEqual(dispatch.PIN_FILE.stat().st_mode & 0o777, 0o600)
        self.assertNotIn('123456', dispatch.PIN_FILE.read_text())
        for request in ('batch-triage', 'batch-triage ', 'batch-triage 654321'):
            self.assertEqual(dispatch.handle(request, 0), 'wrong-pin')
        self.assertEqual(self.started, [])
        self.assertEqual(dispatch.handle('batch-triage 123456', 0), 'queued')
        self.assertEqual(self.started, ['ac-task@batch-triage.service'])
        self.active = 'activating'
        self.assertEqual(dispatch.handle('batch-triage 123456', 0), 'running')
        self.assertEqual(len(self.started), 1)

    def test_wrong_pins_lock_out_the_right_one(self):
        self.set_pin('123456', '123456')
        for _ in range(dispatch.MAX_WRONG):
            self.assertEqual(dispatch.handle('batch-triage 000000', 100), 'wrong-pin')
        self.assertEqual(dispatch.handle('batch-triage 123456', 101), 'locked')
        self.assertEqual(dispatch.handle('pr-42', 101), 'queued')
        self.assertEqual(dispatch.handle('batch-triage 123456', 100 + dispatch.LOCK_SECONDS), 'queued')
        for _ in range(dispatch.MAX_WRONG - 1):
            dispatch.handle('batch-triage 000000', 2000)
        self.assertEqual(dispatch.handle('batch-triage 123456', 2000), 'queued')

    def test_set_pin_refuses_bad_input(self):
        for typed in (('12345', '12345'), ('abcdef', 'abcdef'), ('123456', '123457')):
            with self.assertRaises(SystemExit):
                self.set_pin(*typed)
            self.assertFalse(dispatch.PIN_FILE.exists())


class BatchTriageButton(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dash = load('tetragon-dashboard')

    def post(self, body, reply):
        sent = []

        def send(request):
            sent.append(request)
            if isinstance(reply, Exception):
                raise reply
            return reply
        with mock.patch.object(self.dash, 'LINUX', True), mock.patch('ac_request.send', send), \
             mock.patch.object(self.dash, '_log_exc'):
            return self.dash.start_batch_triage(body)[0], sent

    def test_replies(self):
        good = b'{"pin": "123456"}'
        for reply, status in {'queued': 202, 'running': 409, 'wrong-pin': 403, 'locked': 429, 'no-pin': 503, '': 503}.items():
            self.assertEqual(self.post(good, reply), (status, ['batch-triage 123456']))
        self.assertEqual(self.post(good, OSError('down'))[0], 503)
        self.assertEqual(self.post(good, 'queued')[0], 202)

    def test_malformed_pins_are_not_sent(self):
        for body in (b'', b'[]', b'{}', b'{"pin": 123456}', b'{"pin": "12345"}', b'{"pin": "123456\\nbuild"}',
                     '{"pin": "١٢٣٤٥٦"}'.encode()):
            self.assertEqual(self.post(body, 'queued'), (400, []))

    def test_one_attempt_at_a_time(self):
        with self.dash._batch_triage_attempt:
            self.assertEqual(self.post(b'{"pin": "123456"}', 'queued'), (429, []))


if __name__ == '__main__':
    unittest.main()
