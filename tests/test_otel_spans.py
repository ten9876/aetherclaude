"""Tests for bin/otel-spans.sh (orchestrator spans for Splunk APM).

Run: python3 tests/test_otel_spans.py
Exits non-zero on any failure with a one-line summary per case.

The invariants under test: a run is one trace with a root SERVER span; each
wrapped step is a child of the span around it; a failing step is an ERROR span
and its exit status passes through unchanged; TRACEPARENT names the current
span; a set -e death inside a step still closes that step (as an error) and
the root span, from the EXIT trap.
"""
import http.server
import json
import os
import subprocess
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SPANS_SH = os.path.join(HERE, '..', 'bin', 'otel-spans.sh')
_FAILED = []
_received = []


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


class _Sink(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        _received.append(json.loads(body))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


def spans():
    out = []
    for doc in _received:
        for rs in doc['resourceSpans']:
            svc = rs['resource']['attributes'][0]['value']['stringValue']
            for ss in rs['scopeSpans']:
                for s in ss['spans']:
                    out.append(dict(s, service=svc))
    return out


def run(script, port):
    _received.clear()
    env = dict(os.environ, OTEL_TRACES_URL=f'http://127.0.0.1:{port}/v1/traces')
    p = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=30)
    deadline = time.time() + 5
    while time.time() < deadline:
        time.sleep(0.3)
        n = len(spans())
        time.sleep(0.3)
        if n and n == len(spans()):
            break
    return p


PRELUDE = f'''
set -euo pipefail
source "{SPANS_SH}"
LOCK_KEY=issue-123 AETHER_TRACE_ID=abcd1234
otel_run_begin
trap 'rc=$?; otel_run_end "$rc"' EXIT
'''


def main():
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Sink)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    # 1. Normal run: nested steps, a failing step in a || context, traceparent.
    p = run(PRELUDE + '''
inner() { echo "TP=$(otel_traceparent)"; }
fails() { return 3; }
outer() { otel_step "step inner" inner; }
otel_step "skill outer" outer
otel_step "step fails" fails || echo "rc=$?"
''', port)
    by_name = {s['name']: s for s in spans()}
    root = by_name.get('agent run issue')
    check('one trace, root SERVER span named by run type',
          root is not None and root['kind'] == 2 and 'parentSpanId' not in root
          and len({s['traceId'] for s in spans()}) == 1, str(list(by_name)))
    check('root carries the run and the orchestrator trace id',
          root and {a['key']: a['value'] for a in root['attributes']}.get('aetherclaude.trace_id') == {'stringValue': 'abcd1234'})
    outer, inner = by_name.get('skill outer'), by_name.get('step inner')
    check('steps nest: skill under root, inner step under skill',
          outer and inner and outer['parentSpanId'] == root['spanId'] and inner['parentSpanId'] == outer['spanId'])
    tp = [l for l in p.stdout.splitlines() if l.startswith('TP=')]
    check('TRACEPARENT names the current span',
          tp and tp[0] == f"TP=00-{root['traceId']}-{inner['spanId']}-01", f'{tp} vs {inner and inner["spanId"]}')
    fails = by_name.get('step fails')
    check('failing step is an ERROR span and its exit status passes through',
          fails and fails['status']['code'] == 2 and 'rc=3' in p.stdout and p.returncode == 0, p.stdout + p.stderr)
    check('successful steps are OK', outer['status']['code'] == 1 and root['status']['code'] == 1)
    check('service name', root['service'] == 'aetherclaude-orchestrator')
    check('times are nanoseconds and ordered',
          int(root['startTimeUnixNano']) <= int(outer['startTimeUnixNano']) <= int(outer['endTimeUnixNano'])
          <= int(root['endTimeUnixNano']) and len(root['startTimeUnixNano']) == 19)

    # 2. set -e kills the script inside a step: the trap closes the step and the root as errors.
    p = run(PRELUDE + '''
dies() { false; echo "not reached"; }
otel_step "skill dies" dies
echo "not reached either"
''', port)
    by_name = {s['name']: s for s in spans()}
    check('set -e still ends the script inside a wrapped step', p.returncode != 0 and 'not reached' not in p.stdout,
          f'rc={p.returncode} out={p.stdout!r}')
    check('open step closed as an error from the EXIT trap',
          by_name.get('skill dies', {}).get('status', {}).get('code') == 2, str(by_name.get('skill dies')))
    check('root closed as an error with the exit code',
          by_name.get('agent run issue', {}).get('status', {}).get('code') == 2, str(list(by_name)))

    # 3. Collector down: nothing breaks.
    p = subprocess.run(['bash', '-c', f'set -euo pipefail; source "{SPANS_SH}"; LOCK_KEY=pr-9; otel_run_begin; '
                        'otel_step "s" true; otel_run_end 0; echo done'],
                       env=dict(os.environ, OTEL_TRACES_URL='http://127.0.0.1:9/v1/traces'),
                       capture_output=True, text=True, timeout=30)
    check('unreachable collector is harmless', p.returncode == 0 and p.stdout.strip() == 'done', p.stderr)

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        raise SystemExit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
