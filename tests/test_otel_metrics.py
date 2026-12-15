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
import time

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

    # A background subagent's answer (a delivered task notification) becomes
    # the output of the Agent call it names; an undelivered one does not.
    tn = os.path.join(d, 'tn.jsonl')
    note = ('<task-notification>\n<task-id>a1</task-id>\n<tool-use-id>{id}</tool-use-id>\n<status>completed</status>\n'
            '<summary>Agent "Security audit" finished</summary>\n<result>**Verdict:** no findings &amp; clean</result>\n'
            '</task-notification>')
    with open(tn, 'w') as f:
        for rec in (
            {'type': 'user', 'timestamp': '2026-12-15T10:00:00Z', 'message': {'role': 'user', 'content': 'R' * 50000}},
            {'type': 'assistant', 'timestamp': '2026-12-15T10:00:02Z', 'message': {'role': 'assistant', 'content': [
                {'type': 'tool_use', 'id': 'ag1', 'name': 'Agent', 'input': {'subagent_type': 'security-audit'}},
                {'type': 'tool_use', 'id': 'ag2', 'name': 'Agent', 'input': {'subagent_type': 'security-audit'}}]}},
            {'type': 'user', 'timestamp': '2026-12-15T10:00:03Z', 'message': {'role': 'user', 'content': [
                {'type': 'tool_result', 'tool_use_id': 'ag1', 'content': 'Async agent launched successfully.'},
                {'type': 'tool_result', 'tool_use_id': 'ag2', 'content': 'Async agent launched successfully.'}]}},
            {'type': 'queue-operation', 'operation': 'enqueue', 'timestamp': '2026-12-15T10:00:30Z', 'content': note.format(id='ag2')},
            {'type': 'attachment', 'timestamp': '2026-12-15T10:00:42Z',
             'attachment': {'type': 'queued_command', 'prompt': note.format(id='ag1')}},
            {'type': 'assistant', 'timestamp': '2026-12-15T10:00:50Z', 'message': {'role': 'assistant', 'content': [
                {'type': 'text', 'text': 'The audit came back clean.'}]}}):
            f.write(_json.dumps(rec) + '\n')
    tr = td._parse_claude_trace(tn)
    ag1, ag2 = [s for s in tr['spans'] if s['kind'] == 'tool']
    check('subagent result: delivered notification is the Agent call\'s output',
          ag1['output'].startswith('Background agent completed: Agent "Security audit" finished')
          and '**Verdict:** no findings & clean' in ag1['output'] and ag1['duration_ns'] == 40_000_000_000, ag1['output'])
    check('subagent result: an undelivered notification is left out', ag2['output'] == 'Async agent launched successfully.')
    check('prompt kept to prompt_chars', len(tr['input']) == 32_000, str(len(tr['input'])))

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
          'metrics': {'20fc_multijudge_average': 1.0}, 'created_at': '2026-12-15T03:17:37.000000Z', 'input': 'Review PR #1'}
    old_run, new_run = dict(te, name='turn-1'), dict(te, name='review#7878')
    td._prepare_live_records([old_run, new_run], [])
    adv = {'metric_info': {'9287': {'metric_key_alias': 'agentic_workflow_success', 'status_type': 'success', 'value': [0.0]}},
           'created_at': '2026-12-15T03:17:37Z', 'input': 'Fix issue #1'}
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

    # Runs stored without their text (Splunk's AI-span limit) were scored on
    # nothing: their scores, and their sessions', stay out of the card.
    judged = {'metric_info': {'9287': {'metric_key_alias': 'agentic_workflow_success', 'status_type': 'success', 'value': [1.0]}},
              'created_at': '2026-12-15T14:00:00Z', 'name': 'review#2'}
    s_judged = {'metric_info': {'2fb2': {'metric_key_alias': 'agentic_session_success', 'status_type': 'success', 'value': [0.0]}},
                'created_at': '2026-12-15T14:00:00Z', 'name': 'review#2'}
    whole_run, blank_run = dict(judged, input='Review PR #2', session_id='S1'), dict(judged, input='', session_id='S2')
    loose_run = dict(judged, input='Review PR #3', session_id='S2')
    s1, s2, s3 = dict(s_judged, id='S1'), dict(s_judged, id='S2'), dict(s_judged)
    td._prepare_live_records([whole_run, blank_run, loose_run, dict(judged, input='')], [s1, s2, s3])
    check('blank runs and their sessions: scores left out, others kept',
          not blank_run['_evals'] and not s2['_evals'] and whole_run['_evals'] and loose_run['_evals']
          and s1['_evals'] and s3['_evals'],
          str((blank_run['_evals'], s2['_evals'], s1['_evals'], s3['_evals'])))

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
    mixed = {'input': 'P' * 30000, 'output': 'F' * 1000, 'spans': (
        [{'kind': 'llm', 'input': 'P' * 30000, 'output': 'o' * 500}]
        + [{'kind': 'tool', 'input': '{"command": "ls"}', 'output': 'r' * n} for n in (300, 2000, 9000, 20000, 20000)]
        + [{'kind': 'tool', 'input': '{"command": "ls"}', 'output': 'r' * 20000} for _ in range(10)])}
    td._ao_fit_content(mixed)
    outs = [len(x['output']) for x in mixed['spans'] if x['kind'] == 'tool']
    total = 2 * len(mixed['input']) + 2 * len(mixed['output']) + sum(len(x['input']) + len(x['output']) for x in mixed['spans'])
    posted = {'input': 'P' * 30000, 'output': 'F' * 1000, 'spans': (
        [{'kind': 'llm', 'input': 'P' * 30000, 'output': 'o' * 500},
         {'kind': 'tool', 'input': 'B' * 6000, 'output': '{"state": "COMMENTED"}'}]
        + [{'kind': 'tool', 'input': '{"command": "ls"}', 'output': 'r' * 20000} for _ in range(20)])}
    td._ao_fit_content(posted)
    check('tool text: the agent\'s own arguments are kept before results are',
          posted['spans'][1]['input'] == 'B' * 6000 and len(posted['spans'][2]['output']) < 6000, str(len(posted['spans'][2]['output'])))
    check('tool text: short results whole, long ones cut to one common length within the budget',
          outs[0] == 300 and outs[1] == 2000 and len(set(outs[3:])) == 1 and outs[2] <= outs[3] <= td.AO_TOOL_FIELD_MAX
          and outs[3] > 2000 and total <= td.AO_TRACE_CONTENT_BUDGET, str((outs, total)))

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
    # One paced queue: new runs first, sends spaced by their span counts,
    # resends inside the hourly budget; every send checked, a blank run sent
    # again after a wait, a bounded number of times.
    td.EVENTS_DB = os.path.join(tempfile.mkdtemp(), 'events.db')
    td.init_db()
    td.init_db()   # the column migration is idempotent
    fake = {'kept': {}, 'deleted': [], 'sent': [], 'next': iter(['T2', 'T3', 'T4', 'T5', 'T6'])}
    saved = (td._ao_trace_kept, td._ao_delete_trace, td._ao_forward_isolated, td._ao_run_spans, td._ao_enabled)
    td._ao_trace_kept = lambda tid: fake['kept'].get(tid, (0, 0))
    td._ao_delete_trace = lambda tid: fake['deleted'].append(tid)
    def fake_forward(e):
        fake['sent'].append(e['ref'])
        return f"https://c/#/x/sessions/S?traceId={next(fake['next'])}&tableLevel=traces"
    td._ao_forward_isolated = fake_forward
    td._ao_run_spans = lambda e: 30
    td._ao_enabled = lambda: True
    def queued(rid=1):
        c = sqlite3.connect(td.EVENTS_DB)
        r = c.execute('SELECT trace_id, state, due, attempts, priority FROM ao_resend WHERE row_id=?', (rid,)).fetchone()
        c.close()
        return r
    gap = 30 * 60 / td.AO_SPANS_PER_MIN
    try:
        c = sqlite3.connect(td.EVENTS_DB)
        c.execute("INSERT INTO eval_results (id, kind, flow, ref) VALUES (1, 'run', 'review', '7'), (2, 'run', 'review', '8'), "
                  "(3, 'run', 'review', '9')")
        c.commit()
        entry = {'flow': 'review', 'ref': '7', 'jsonl_path': '/x'}
        td._ao_queue(c, 2, {'flow': 'review', 'ref': '8', 'jsonl_path': '/x'}, 'OLD8', 'send', 0)   # a resend
        c.close()
        td.ao_forward_later(1, dict(entry, scores={'x': 1}))
        check('new run queued to send first, with only the forwarding fields',
              queued(1)[1] == 'send' and queued(1)[4] == 1, str(queued(1)))
        now = time.time()
        td._ao_resend_tick(now=now)
        c = sqlite3.connect(td.EVENTS_DB)
        url = c.execute('SELECT galileo_trace_url FROM eval_results WHERE id=1').fetchone()[0]
        c.close()
        check('queue: the new run goes before the waiting resend; row linked; check queued',
              fake['sent'] == ['7'] and 'traceId=T2' in url and queued(1)[:2] == ('T2', 'check') and queued(1)[3] == 1
              and queued(2)[1] == 'send', str((fake['sent'], url, queued(1))))
        td._ao_resend_tick(now=now + gap - 30)
        check('queue: the next send waits until the last one\'s spans have refilled', fake['sent'] == ['7'])
        td._ao_resend_tick(now=now + gap + 1)
        check('queue: then the resend goes, replacing its old trace',
              fake['sent'] == ['7', '8'] and fake['deleted'] == ['OLD8'] and queued(2)[:2] == ('T3', 'check'),
              str((fake, queued(2))))
        c = sqlite3.connect(td.EVENTS_DB)
        c.execute('DELETE FROM ao_sends')
        c.execute('INSERT INTO ao_sends VALUES (?, ?)', (now - 3000, td.AO_HOURLY_SPAN_BUDGET - 10))
        td._ao_queue(c, 3, {'flow': 'review', 'ref': '9', 'jsonl_path': '/x'}, None, 'send', 0)
        c.close()
        td._ao_resend_tick(now=now)
        check('queue: a resend waits while the hour\'s sends would pass the budget', fake['sent'] == ['7', '8'])
        td.ao_forward_later(3, {'flow': 'review', 'ref': '9', 'jsonl_path': '/x'})
        td._ao_resend_tick(now=time.time() + 1)
        check('queue: a new run is not held by the hourly budget', fake['sent'] == ['7', '8', '9'], str(fake['sent']))

        c = sqlite3.connect(td.EVENTS_DB)
        td._ao_queue(c, 1, entry, 'T1', 'check', 0, attempts=1, sent_at=now - 200)
        c.close()
        td._ao_resend_tick(now=now)
        check('check: not searchable yet -> checked again shortly', queued()[1] == 'check' and queued()[2] == now + 120, str(queued()))
        fake['kept']['T1'] = (0, 25)
        td._ao_resend_tick(now=now + 120)
        check('check: a blank run is sent again after a wait, behind new runs',
              queued()[1] == 'send' and queued()[2] == now + 120 + td.AO_RESEND_WAIT and queued()[4] == 0, str(queued()))
        fake['kept']['T1'] = (24, 25)
        c = sqlite3.connect(td.EVENTS_DB)
        td._ao_queue(c, 1, entry, 'T1', 'check', 0, attempts=1, sent_at=0)
        c.close()
        td._ao_resend_tick(now=now)
        check('check: a whole run leaves the queue', queued() is None)
        c = sqlite3.connect(td.EVENTS_DB)
        td._ao_queue(c, 1, entry, 'T9', 'check', 0, attempts=td.AO_SEND_MAX, sent_at=0)
        c.close()
        fake['kept']['T9'] = (1, 25)
        td._ao_resend_tick(now=now)
        check('check: gives up after the last send', queued() is None)
    finally:
        td._ao_trace_kept, td._ao_delete_trace, td._ao_forward_isolated, td._ao_run_spans, td._ao_enabled = saved
    t0 = time.time()
    c = sqlite3.connect(td.EVENTS_DB)
    c.execute("INSERT INTO eval_results (id, kind, flow, ref, ts, jsonl_path, galileo_trace_url) VALUES "
              "(5, 'run', 'review', '9', '2026-12-15T10:00:00Z', '/x', 'https://c/#/s/S?traceId=T5&x=1'), "
              "(6, 'run', 'review', '8', '2026-12-14T10:00:00Z', '/x', 'https://c/#/s/S?traceId=T6')")
    c.commit(); c.close()
    td._ao_requeue('2026-12-15T00:00:00Z')
    check('requeue: runs since the time are queued for a check of their current trace',
          queued(5)[:2] == ('T5', 'check') and queued(6) is None, str((queued(5), queued(6))))
    td._ao_requeue('2026-12-15T00:00:00Z', whole=True)
    check('requeue: a run already queued is left as it is', queued(5)[:2] == ('T5', 'check'), str(queued(5)))
    c = sqlite3.connect(td.EVENTS_DB); c.execute('DELETE FROM ao_resend WHERE row_id=5'); c.commit(); c.close()
    td._ao_requeue('2026-12-15T00:00:00Z', whole=True)
    check('requeue whole: queued to be sent again, behind new runs and resends',
          queued(5)[:2] == ('T5', 'send') and queued(5)[4] == -1, str(queued(5)))
    c = sqlite3.connect(td.EVENTS_DB)
    c.execute('INSERT INTO ao_sends VALUES (?, ?)', (time.time() - 3000, td.AO_HOURLY_SPAN_BUDGET))
    c.commit(); c.close()
    saved_spans, saved_fwd = td._ao_run_spans, td._ao_forward_isolated
    td._ao_run_spans, td._ao_forward_isolated = (lambda e: 30), (lambda e: 1 / 0)
    try:
        td._ao_resend_tick(now=time.time() + 1)
    finally:
        td._ao_run_spans, td._ao_forward_isolated = saved_spans, saved_fwd
    check('requeue whole: held by the hourly budget like a resend', queued(5)[1] == 'send')
    c = sqlite3.connect(td.EVENTS_DB)
    td._ao_queue(c, 7, {'flow': 'review', 'ref': '7'}, 'GONE', 'check', 0, sent_at=0)
    c.execute('DELETE FROM ao_resend WHERE row_id=5'); c.commit(); c.close()
    saved_kept = td._ao_trace_kept
    td._ao_trace_kept = lambda tid: (0, 0)
    try:
        td._ao_resend_tick(now=t0)
    finally:
        td._ao_trace_kept = saved_kept
    check('requeue: a trace that no longer exists is sent again', queued(7)[1] == 'send', str(queued(7)))
    check('trace id read from a console link',
          td._ao_trace_id_from_url('https://c/#/x/sessions/S?traceId=abc&tableLevel=traces') == 'abc'
          and td._ao_trace_id_from_url(None) is None)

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
