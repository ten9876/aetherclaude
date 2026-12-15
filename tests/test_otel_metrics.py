"""Unit tests for tetragon-dashboard.py's metrics export to the collector.

Run: python3 tests/test_otel_metrics.py
Exits non-zero on any failure with a one-line summary per case.

The invariants under test: one export carries the posture score, each ring's
health (100/60/0 by status), every numeric ring counter it lists, and the last
24 hours' blast-radius and Antares verdict counts from the action log, as
OTLP gauges; non-numeric counters are left out. Agent Observability links open
the forwarded trace inside its session, and the Splunk dashboard spec lays out
cleanly and charts only metrics the dashboard exports. Ring 2 leaves Claude
Code's own analytics intake out of its denial count and alerts.
"""
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('tetragon_dashboard',
                                              os.path.join(HERE, '..', 'bin', 'tetragon-dashboard.py'))
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)

_FAILED = []


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


def gauges(metrics):
    out = {}
    for m in metrics:
        for dp in m['gauge']['dataPoints']:
            attrs = tuple(sorted((a['key'], a['value']['stringValue']) for a in dp['attributes']))
            out[(m['name'], attrs)] = dp['asDouble']
    return out


def main():
    d = tempfile.mkdtemp()
    td.ISSUE_ACTIONS_DB = os.path.join(d, 'issue-actions.db')
    c = sqlite3.connect(td.ISSUE_ACTIONS_DB)
    c.execute("CREATE TABLE issue_actions (id INTEGER PRIMARY KEY, issue_number INTEGER, action TEXT, "
              "state TEXT, outcome TEXT, detail TEXT, run_id TEXT, "
              "created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')))")
    rows = [('blast_radius', 'above', '0 hours'), ('blast_radius', 'below', '-1 hours'),
            ('blast_radius', 'below', '-2 hours'), ('blast_radius', 'above', '-30 hours'),
            ('detect', 'localized', '-3 hours'), ('triage', 'done', '-1 hours')]
    for action, state, ago in rows:
        c.execute("INSERT INTO issue_actions (issue_number, action, state, outcome, created_at) "
                  "VALUES (1, ?, ?, 'success', strftime('%Y-%m-%dT%H:%M:%S', 'now', ?))", (action, state, ago))
    c.commit(); c.close()

    with td.lock:
        td.ring_stats.pop('posture', None)
    check('nothing exported before the first ring scan', td.otel_metrics_snapshot(now_ns=1) == [])

    with td.lock:
        td.ring_stats['posture'] = {'score': 87, 'rings': {'r1': {'status': 'green'}, 'r2': {'status': 'yellow'},
                                                           'r3': {'status': 'red'}}}
        td.ring_stats['r1_packets_blocked'] = 399
        td.ring_stats['r6_findings_24h'] = 4
        td.ring_stats['r9_prs_open'] = 'n/a'
        td.ring_stats['agent_running'] = True
    g = gauges(td.otel_metrics_snapshot(now_ns=1))
    check('posture score', g.get(('aetherclaude.posture.score', ())) == 87, str(g.get(('aetherclaude.posture.score', ()))))
    check('ring health by status', g.get(('aetherclaude.ring.health', (('ring', 'r1'), ('status', 'green')))) == 100
          and g.get(('aetherclaude.ring.health', (('ring', 'r2'), ('status', 'yellow')))) == 60
          and g.get(('aetherclaude.ring.health', (('ring', 'r3'), ('status', 'red')))) == 0)
    check('numeric ring counters', g.get(('aetherclaude.r1_packets_blocked', ())) == 399
          and g.get(('aetherclaude.r6_findings_24h', ())) == 4)
    check('non-numeric counters are left out', ('aetherclaude.r9_prs_open', ()) not in g)
    check('agent_running as 0/1', g.get(('aetherclaude.agent_running', ())) == 1)
    check('blast radius counts cover the last 24h only',
          g.get(('aetherclaude.blast_radius.prs_24h', (('state', 'above'),))) == 1
          and g.get(('aetherclaude.blast_radius.prs_24h', (('state', 'below'),))) == 2, str(
              {k: v for k, v in g.items() if k[0].startswith('aetherclaude.blast')}))
    check('Antares verdict counts', g.get(('aetherclaude.antares.runs_24h', (('state', 'localized'),))) == 1)

    ev = sqlite3.connect(':memory:')
    ev.execute("CREATE TABLE events (source TEXT, policy TEXT, args TEXT, "
               "created_at TEXT DEFAULT (datetime('now')))")
    for args in ('DENIED: http-intake.logs.us5.datadoghq.com',) * 5 + ('DENIED: example.com', 'DENIED: evil.test'):
        ev.execute("INSERT INTO events (source, policy, args) VALUES ('tinyproxy', 'domain-filter', ?)", (args,))
    ev.execute("INSERT INTO events (source, policy, args, created_at) VALUES "
               "('tinyproxy', 'domain-filter', 'DENIED: old.test', datetime('now', '-2 days'))")
    n = ev.execute(td._R2_DENIED_24H_SQL, td._R2_EXPECTED_ARGS).fetchone()[0]
    check('r2 counts other denials in 24h, not the Claude Code analytics intake', n == 2, str(n))
    before = len(td.stats['alerts'])
    td.append_event({'time': 't', 'type': 'PROXY', 'args': 'DENIED: http-intake.logs.us5.datadoghq.com',
                     'policy': 'domain-filter', 'source': 'tinyproxy'})
    quiet = len(td.stats['alerts']) == before
    td.append_event({'time': 't', 'type': 'PROXY', 'args': 'DENIED: evil.test',
                     'policy': 'domain-filter', 'source': 'tinyproxy'})
    check('expected denial raises no alert; any other does', quiet and len(td.stats['alerts']) == before + 1)

    import json as _json
    tj = os.path.join(d, 't.jsonl')
    with open(tj, 'w') as f:
        for rec in (
            {'type': 'user', 'timestamp': '2026-12-14T10:00:00.000Z', 'message': {'role': 'user', 'content': 'Review PR #1'}},
            {'type': 'assistant', 'timestamp': '2026-12-14T10:00:04.000Z', 'message': {
                'role': 'assistant', 'model': 'claude-opus-5-5',
                'usage': {'input_tokens': 2, 'output_tokens': 50, 'cache_read_input_tokens': 9000},
                'content': [{'type': 'text', 'text': 'Looking.'},
                            {'type': 'tool_use', 'id': 'tu1', 'name': 'Bash', 'input': {'command': 'ls'}}]}},
            {'type': 'assistant', 'timestamp': '2026-12-14T10:00:04.100Z', 'message': {
                'role': 'assistant', 'model': 'claude-opus-5-5', 'usage': {'input_tokens': 0, 'output_tokens': 0},
                'content': [{'type': 'thinking', 'thinking': ''}]}},
            {'type': 'user', 'timestamp': '2026-12-14T10:00:06.500Z', 'message': {'role': 'user', 'content': [
                {'type': 'tool_result', 'tool_use_id': 'tu1', 'content': 'a b'}]}},
            {'type': 'assistant', 'timestamp': '2026-12-14T10:00:10.000Z', 'message': {
                'role': 'assistant', 'model': 'claude-opus-5-5', 'usage': {'input_tokens': 3, 'output_tokens': 20},
                'content': [{'type': 'text', 'text': 'Done.'}]}}):
            f.write(_json.dumps(rec) + '\n')
    tr = td._parse_claude_trace(tj)
    llm1, tool1, llm2 = tr['spans']
    check('transcript: run start and duration from timestamps',
          tr['start'].isoformat() == '2026-12-14T10:00:00+00:00' and tr['duration_ns'] == 10_000_000_000, str(tr['start']))
    check("transcript: LLM turn runs from the model's last input to the reply",
          llm1['duration_ns'] == 4_000_000_000 and llm2['duration_ns'] == 3_500_000_000)
    check('transcript: tool call runs from the reply to its result', tool1['duration_ns'] == 2_500_000_000)
    check('transcript: context tokens include cached input', tr['context_tokens'] == 9005 and tr['in_tokens'] == 5)

    stream = td.AO_STREAM_URL.format(console='https://c', project_id='P', stream_id='S')
    check('AO link: trace inside its session',
          td._ao_trace_url(stream, 'SESS', 'T') ==
          'https://c/#/agent-obs/project/P/agent-streams/S/sessions/SESS?traceId=T&tableLevel=traces&tabView=conversation',
          td._ao_trace_url(stream, 'SESS', 'T'))
    check('AO link: no session -> stream page with the trace', td._ao_trace_url(stream, None, 'T') == stream + '?traceId=T')
    check('AO link: no trace id -> session page', td._ao_trace_url(stream, 'SESS', None) == stream + '/sessions/SESS')
    check('AO link: nothing known -> stream page', td._ao_trace_url(stream, None, None) == stream)

    class _Ctx:
        trace_id = 0xe68dc5b18a263388f9160c16f76c26b3

    class _Ids:
        span_context = _Ctx()

    class _Logger:
        _otel_ids = {'client-id': _Ids()}

    class _Trace:
        id = 'client-id'

    check('AO console trace id = OTel trace id as a v4 UUID',
          td._ao_console_trace_id(_Logger(), _Trace()) == 'e68dc5b1-8a26-4388-b916-0c16f76c26b3',
          str(td._ao_console_trace_id(_Logger(), _Trace())))
    check('AO console trace id: None when the SDK hides it', td._ao_console_trace_id(object(), _Trace()) is None)

    od = importlib.util.spec_from_file_location('o11y_dashboard', os.path.join(HERE, '..', 'bin', 'o11y-dashboard.py'))
    o11y = importlib.util.module_from_spec(od)
    od.loader.exec_module(o11y)
    plan = o11y.layout()
    check('O11y dashboard: every row fills 12 columns, names unique', len(plan) == sum(len(c) for _, c in o11y.ROWS))
    exported = {f'aetherclaude.{k}' for k in td._OTEL_RING_COUNTERS} | {
        'aetherclaude.posture.score', 'aetherclaude.ring.health', 'aetherclaude.agent_running',
        'aetherclaude.blast_radius.prs_24h', 'aetherclaude.antares.runs_24h'}
    import re
    charted = {m for spec, *_ in plan for m in re.findall(r"data\('(aetherclaude\.[a-z0-9_.]+)'", spec['programText'])}
    check('O11y dashboard charts only metrics the dashboard exports', charted <= exported, str(charted - exported))

    from datetime import datetime, timedelta, timezone
    trace = {'metric_info': {
        'b10a': {'metric_key_alias': 'prompt_injection', 'status_type': 'success', 'value': 0.72},
        'b10a_boolean_from_prob': {'metric_key_alias': 'prompt_injection', 'status_type': 'success', 'value': [0.0]},
        'e96b': {'metric_key_alias': 'input_pii', 'status_type': 'success', 'value': 'Not Found'},
        'e22b': {'metric_key_alias': 'pii', 'status_type': 'success', 'value': ['email']},
        '8f6d': {'metric_key_alias': 'instruction_adherence', 'status_type': 'roll_up', 'value': None},
        '20fc': {'metric_key_alias': 'tool_error_rate', 'status_type': 'roll_up', 'value': None},
        '9287': {'metric_key_alias': 'agentic_workflow_success', 'status_type': 'success', 'value': [1.0]},
        'tox': {'metric_key_alias': 'toxicity', 'status_type': 'not_computed', 'value': None},
        'other': {'metric_key_alias': 'cost', 'status_type': 'success', 'value': 0.5}},
        'metrics': {'8f6d_multijudge_average': 0.75, '20fc_multijudge_average': 0.0}}
    v = td._record_eval_values(trace)
    check('eval values: probability flagged at 0.5, boolean twin ignored', v.get('prompt_injection') == 1.0, str(v))
    check('eval values: PII found vs Not Found', v.get('pii') == 1.0 and v.get('input_pii') == 0.0, str(v))
    check('eval values: rolled-up judge means from the record metrics',
          v.get('instruction_adherence') == 0.75 and v.get('tool_error_rate') == 0.0, str(v))
    check('eval values: list values averaged; unscored and unknown evaluators left out',
          v.get('agentic_workflow_success') == 1.0 and 'toxicity' not in v and 'cost' not in v, str(v))
    now = datetime.now(timezone.utc)
    day, old_t = now - timedelta(hours=1), now - timedelta(days=5)
    traces = [{'_evals': {'instruction_adherence': 1.0, 'pii': 0.0}, '_t': day},
              {'_evals': {'instruction_adherence': 0.5, 'pii': 1.0}, '_t': old_t}]
    sessions = [{'_evals': {'agentic_session_success': 1.0}, '_t': day}]
    rows = {r['name']: r for r in td._live_eval_rows(traces, sessions, now - timedelta(hours=24))}
    check('eval rows: all ten evaluators listed', len(rows) == 10, str(list(rows)))
    ia, pii, ac, ae = rows['instruction_adherence'], rows['pii'], rows['agentic_session_success'], rows['agent_efficiency']
    check('eval rows: 24h and 14d windows with counts',
          ia['pct'] == 100 and ia['base_pct'] == 75 and ia['n'] == 1 and ia['base_n'] == 2
          and pii['pct'] == 0 and pii['base_pct'] == 50, str((ia, pii)))
    check('eval rows: session-level judges use sessions; unscored ones are None',
          ac['pct'] == 100 and ac['level'] == 'session' and ae['pct'] is None and ae['base_pct'] is None, str((ac, ae)))
    check('eval rows: direction per evaluator',
          rows['tool_error_rate']['better'] == 'low' and rows['toxicity']['group'] == 'guardrail' and ia['better'] == 'high')

    te = {'metric_info': {'20fc': {'metric_key_alias': 'tool_error_rate', 'status_type': 'roll_up', 'value': None}},
          'metrics': {'20fc_multijudge_average': 1.0}, 'created_at': '2026-12-15T03:17:37.000000Z'}
    old_run, new_run = dict(te, name='turn-1'), dict(te, name='review#7878')
    td._prepare_live_records([old_run, new_run], [])
    adv = {'metric_info': {'9287': {'metric_key_alias': 'agentic_workflow_success', 'status_type': 'success', 'value': [0.0]}},
           'created_at': '2026-12-15T03:17:37Z'}
    s_old = {'metric_info': {'2fb2': {'metric_key_alias': 'agentic_session_success', 'status_type': 'success', 'value': [0.0]},
                             '16a8': {'metric_key_alias': 'agent_efficiency', 'status_type': 'success', 'value': [0.0]}},
             'created_at': '2026-12-15T03:00:00Z'}
    s_new = dict(s_old, created_at='2026-12-15T05:21:00Z')
    a_old, a_new = dict(adv, name='turn-3'), dict(adv, name='implement#7326')
    td._prepare_live_records([a_old, a_new], [s_old, s_new])
    check('pre-fix runs and sessions: tool-dependent judges left out, later ones kept',
          'agentic_workflow_success' not in a_old['_evals'] and a_new['_evals'].get('agentic_workflow_success') == 0.0
          and not s_old['_evals'] and s_new['_evals'].get('agent_efficiency') == 0.0,
          str((a_old['_evals'], a_new['_evals'], s_old['_evals'], s_new['_evals'])))
    check('tool errors from pre-fix traces (empty tool spans) are left out',
          'tool_error_rate' not in old_run['_evals'] and new_run['_evals'].get('tool_error_rate') == 1.0
          and new_run['_t'] is not None, str((old_run['_evals'], new_run['_evals'])))

    gone = {'state': 'degraded', 'last_error': 'admission scanning is off for one or more connector roots; the gateway log names each root',
            'details': {'admission_scanning_off': ['claudecode'], 'watch_roots_unavailable': 2}}
    check('watcher degraded only by deleted watch folders is recognised',
          td._dc_watcher_only_missing_roots(gone)
          and not td._dc_watcher_only_missing_roots(dict(gone, last_error='fsnotify: too many open files'))
          and not td._dc_watcher_only_missing_roots(dict(gone, details={'watch_roots_unavailable': 0}))
          and not td._dc_watcher_only_missing_roots({'state': 'running'}))

    # Span text is fitted to the trace budget: the prompt once, tools shortened evenly.
    big = {'input': 'P' * 4000, 'output': 'F' * 500, 'spans': (
        [{'kind': 'llm', 'input': 'P' * 4000, 'output': 'o' * 200}]
        + [{'kind': 'tool', 'input': 'a' * 4000, 'output': 'r' * 4000} for _ in range(58)]
        + [{'kind': 'llm', 'input': 'P' * 4000, 'output': 'o' * 200}])}
    td._ao_fit_content(big)
    total = len(big['input']) + len(big['output']) + sum(len(x['input']) + len(x['output']) for x in big['spans'])
    check('a 58-tool run fits the trace budget', total <= td.AO_TRACE_CONTENT_BUDGET, str(total))
    check('the prompt goes only into the first model turn',
          big['spans'][0]['input'] == 'P' * 4000 and big['spans'][-1]['input'] == td.AO_LATER_TURN_INPUT)
    check('shortened tool text says so', big['spans'][1]['output'].endswith('…[truncated]'))
    small = {'input': 'p', 'output': 'f', 'spans': [{'kind': 'tool', 'input': '{"command": "ls"}', 'output': 'x' * 900}]}
    td._ao_fit_content(small)
    check('short tool text is left whole', small['spans'][0]['output'] == 'x' * 900)

    # Eval quality tile: daily flows and the two live groups, equal weight.
    live = {'quality': [{'better': 'high', 'pct': 0, 'base_pct': 0}, {'better': 'high', 'pct': 86, 'base_pct': 86},
                        {'better': 'high', 'pct': 0}, {'better': 'high', 'pct': 0}, {'better': 'low', 'pct': 85}],
            'guardrail': [{'better': 'low', 'pct': 0}, {'better': 'low', 'pct': 10}, {'better': 'low', 'pct': 0},
                          {'better': 'low', 'pct': 0}, {'better': 'low', 'pct': 0}]}
    groups = td._live_group_scores(live)
    check('live group scores: quality 20.2, guardrails 98', round(groups['quality'], 1) == 20.2 and groups['guardrail'] == 98.0, str(groups))
    check('tile: 3 flows + 2 live groups, equal parts (today: 74%)', td._eval_tile_score([1.0, 1.0, 0.5], groups) == 74)
    check('tile: no live data gives the daily mean (83%)', td._eval_tile_score([1.0, 1.0, 0.5], {}) == 83)
    check('tile: a group without data is left out',
          td._eval_tile_score([1.0], td._live_group_scores({'quality': [{'better': 'high', 'pct': None, 'base_pct': None}],
                                                            'guardrail': [{'better': 'low', 'pct': 20}]})) == 90)
    check('tile: baseline used when the rolling window is empty',
          td._live_group_scores({'quality': [{'better': 'high', 'pct': None, 'base_pct': 60}]})['quality'] == 60)
    check('tile: nothing at all gives no score', td._eval_tile_score([], {}) is None)

    # galileo_forward: no start times reach the SDK, the real ones ride in metadata.
    import types
    rec = []
    class FakeLogger:
        def __init__(self, **kw): pass
        def __getattr__(self, name):
            def call(*a, **kw):
                rec.append((name, kw))
                return types.SimpleNamespace(id='x')
            return call
    fake = types.ModuleType('splunk_ao'); fake.SplunkAOLogger = FakeLogger
    saved_mod, saved_enabled = sys.modules.get('splunk_ao'), td._ao_enabled
    d2 = tempfile.mkdtemp(); tp = os.path.join(d2, 't.jsonl')
    with open(tp, 'w') as f:
        f.write(json.dumps({'type': 'user', 'timestamp': '2026-12-15T10:00:00Z', 'message': {'role': 'user', 'content': 'do it'}}) + '\n')
        f.write(json.dumps({'type': 'assistant', 'timestamp': '2026-12-15T10:00:05Z', 'message': {'role': 'assistant', 'content': [
            {'type': 'text', 'text': 'ok'}, {'type': 'tool_use', 'id': 'toolu_1', 'name': 'Bash', 'input': {'command': 'ls'}}]}}) + '\n')
        f.write(json.dumps({'type': 'user', 'timestamp': '2026-12-15T10:00:07Z', 'message': {'role': 'user', 'content': [
            {'type': 'tool_result', 'tool_use_id': 'toolu_1', 'content': 'x' * 3000}]}}) + '\n')
        f.write(json.dumps({'type': 'assistant', 'timestamp': '2026-12-15T10:01:40Z', 'message': {'role': 'assistant', 'content': [{'type': 'text', 'text': 'done'}]}}) + '\n')
    try:
        sys.modules['splunk_ao'] = fake; td._ao_enabled = lambda: True
        for durations in (True, False):
            rec.clear(); td.AO_SEND_DURATIONS = durations
            td.galileo_forward({'flow': 'implement', 'ref': '', 'status': 'ok', 'jsonl_path': tp})
            sent = [kw for name, kw in rec if name.startswith(('start_trace', 'add_'))]
            agent = next(kw for name, kw in rec if name == 'add_agent_span')
            tool = next(kw for name, kw in rec if name == 'add_tool_span')
            check(f'forward (durations={durations}): no start time reaches the SDK', sent and all(kw.get('created_at') is None for kw in sent))
            check(f'forward (durations={durations}): real start and length in metadata',
                  agent['metadata'].get('run_started_at') == '2026-12-15T10:00:00Z' and agent['metadata'].get('run_seconds') == '100')
            check(f'forward (durations={durations}): durations follow the switch',
                  (agent.get('duration_ns') == 100 * 10**9) if durations else agent.get('duration_ns') is None)
            check(f'forward (durations={durations}): tool text arrives fitted', len(tool['output']) <= td.AO_TOOL_FIELD_MAX and tool['tool_call_id'] == 'toolu_1')
    finally:
        td._ao_enabled = saved_enabled; td.AO_SEND_DURATIONS = True
        if saved_mod is None:
            sys.modules.pop('splunk_ao', None)
        else:
            sys.modules['splunk_ao'] = saved_mod

    # Forwarding runs in a child process with a timeout; a hang before any span
    # left is retried once, a hang while sending is not (it would duplicate).
    import subprocess as _sp
    calls, real_run = [], td.subprocess.run
    def fake_run(script):
        def run(cmd, **kw):
            calls.append(kw.get('env', {}).get('OTEL_BSP_MAX_EXPORT_BATCH_SIZE'))
            step = script.pop(0)
            if step == 'hang-early':
                raise _sp.TimeoutExpired(cmd, kw['timeout'], output='')
            if step == 'hang-late':
                raise _sp.TimeoutExpired(cmd, kw['timeout'], output=b'stage spans\n')
            return _sp.CompletedProcess(cmd, 0, stdout='stage spans\n{"url": "https://ao/x"}\n', stderr='')
        return run
    try:
        td.subprocess.run = fake_run(['ok'])
        check('isolated forward returns the child\'s link', td._ao_forward_isolated({'flow': 'review', 'ref': '1'}) == 'https://ao/x')
        check('child runs with small export batches', calls[-1] == str(td.AO_EXPORT_BATCH_SIZE))
        calls.clear(); td.subprocess.run = fake_run(['hang-early', 'ok'])
        check('hang before any span: retried once', td._ao_forward_isolated({'flow': 'review'}) == 'https://ao/x' and len(calls) == 2)
        calls.clear(); td.subprocess.run = fake_run(['hang-late', 'ok'])
        check('hang while sending spans: not retried', td._ao_forward_isolated({'flow': 'review'}) is None and len(calls) == 1)
        calls.clear(); td.subprocess.run = fake_run(['hang-early', 'hang-early'])
        check('two early hangs: gives up', td._ao_forward_isolated({'flow': 'review'}) is None and len(calls) == 2)
    finally:
        td.subprocess.run = real_run
    env = {k: v for k, v in os.environ.items() if not k.startswith(('SPLUNK_AO', 'GALILEO'))}
    env['HOME'] = tempfile.mkdtemp()     # no ~/.env: Agent Observability unconfigured
    r = real_run([sys.executable, td.__file__, '--ao-forward'], input='{"flow": "review", "ref": "1"}',
                 capture_output=True, text=True, timeout=120, env=env)
    check('--ao-forward child prints {"url": null} when unconfigured',
          r.returncode == 0 and r.stdout.strip().splitlines()[-1] == '{"url": null}', r.stdout[-200:] + r.stderr[-300:])

    rt = td._route_template
    check('route template: ids and query strings stripped',
          rt('/api/agent-walk/1f2e3d4c?trace=abc') == '/api/agent-walk/{id}'
          and rt('/api/prs') == '/api/prs' and rt('/') == '/' and rt('/issue/7880/x') == '/issue/{id}/x'
          and rt('/a/b/c/d/e/f') == '/a/b/c/d'
          and rt('/api/x/15358b8f-80e5-4983-b32a-a1d1a63804ca') == '/api/x/{id}',
          str([rt('/api/agent-walk/1f2e3d4c?trace=abc'), rt('/issue/7880/x')]))
    calls = []

    class _Req:
        path = '/api/prs?x=1'

    td._dash_tracer = None
    wrapped = td._traced_request(lambda self: calls.append(self.path) or 'served', 'GET')
    check('request wrapper is transparent when tracing is off', wrapped(_Req()) == 'served' and calls == ['/api/prs?x=1'])

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        sys.exit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
