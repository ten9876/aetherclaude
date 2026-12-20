"""Linux telemetry and job boundaries, using no system services."""
import importlib.util
from pathlib import Path
import unittest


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


if __name__ == '__main__':
    unittest.main()
