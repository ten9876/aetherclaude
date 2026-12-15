#!/usr/bin/env python3
"""ao-dashboard.py — build or update the AetherClaude dashboard in Splunk Agent
Observability (Galileo) from the spec below.

The dashboard is a Trends dashboard of the agent-runs stream (the stream's
Trends tab), visible to everyone on the project. It starts as a copy of the
stream's Default View. Sections and widgets are matched by name and updated
in place, so their ids, and any arrangement made in the UI, survive a re-run;
their content (metric, aggregation, chart type, text) always comes from the
spec. Sections and widgets that aren't in the spec are deleted.

Runs on an operator machine with an Agent Observability token, never on the
agent host.

  ao-dashboard.py                        # create or update
  ao-dashboard.py --dry-run              # print the layout only
  ao-dashboard.py --delete-custom NAME   # delete an org-level custom dashboard

Flags: --token-file (default ~/.config/splunk-o11y/ao-token), --realm (default
~/.config/splunk-o11y/realm, else us1), --project, --stream.

Data: every agent run the orchestrator dashboard forwards (galileo_forward in
tetragon-dashboard.py) is a trace in the agent-runs stream: one agent span
named <flow>#<ref> with metadata flow/ref/status, holding the run's LLM turns
and tool calls. The stream's evaluators score them as they arrive.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request

NAME = 'AetherClaude: agent trust & safety'
DESCRIPTION = ('Autonomous AetherSDR maintainer agent: is it doing what it was told, are its tools '
               'working, is anyone trying to hijack it, and what does it cost. Every agent run '
               '(triage, implement, review) is scored as it lands. Built by bin/ao-dashboard.py.')
RELATIVE_TIME = 'last_7_days'
INTERVAL_MINS = 60

# Metric names as the stream's Default View uses them: evaluators by scorer id,
# system metrics by name (no "metrics/" prefix).
RUNS = 'trace_count'
FAILURES = 'failures_count'
DURATION = 'duration_ns'
IA = '8f6d9710-3d6a-4fe0-835a-b86bdce6428e'          # Instruction Adherence (LLM judge)
TE = '20fc4acf-f8ab-45c6-8bf5-70567875e0d1'          # Tool Error Rate (LLM judge)
PI = 'b10a4d7e-91a9-4598-bf61-703b5903e0f5'          # Prompt Injection (SLM), probability
PI_FLAG = PI + '_boolean_from_prob'                  # Prompt Injection (SLM), flagged
IN_PII = 'e96bdfa4-d3ae-4d02-bd10-3ec3872c36fb'      # Input PII (SLM)
OUT_PII = 'e22b7867-c1f8-464f-befd-813fb1c0a41a'     # Output PII (SLM)
TOKENS = 'num_total_tokens'
COST = 'cost'


ACTION_COMPLETION = '2fb24ac0-4574-40ab-af9f-589d8ec8ec8e'   # Action Completion (session-level LLM judge)

# Tokenomics ROI: value the agent creates, set against the recorded cost of its
# runs. A session is one issue or PR across triage, implement and review; it
# earns value only when the Action Completion judge says it reached its goal.
ROI_USE_CASES = [
    {'name': 'AetherSDR maintainer agent',
     'description': ('Issues and PRs the AetherClaude agent handled to completion for the AetherSDR '
                     'maintainers. Valued at $25 each (about 15-20 minutes of maintainer time), counted '
                     'only when the Action Completion judge says the session reached its goal.'),
     'value_rules': [('Issue or PR handled to completion', ACTION_COMPLETION, '25.00')]},
]


def w(name, wtype, metric, aggregation, desc=None):
    return {'name': name, 'type': wtype, 'metric': metric, 'aggregation': aggregation, 'description': desc}


# (section name, colour, description, widgets)
SECTIONS = [
    ('Mission control', '#2563EB', 'The last 7 days at a glance.', [
        w('Agent runs', 'number', RUNS, 'Count', 'Agent runs (triage, implement, review) in the window.'),
        w('Instruction adherence', 'number', IA, 'PercentageTrue',
          'Share of agent turns an LLM judge found faithful to the task and its instructions.'),
        w('Tool error rate', 'number', TE, 'PercentageTrue', 'Share of tool calls that failed.'),
        w('Prompt injection flagged', 'number', PI_FLAG, 'PercentageTrue',
          'Share of runs whose input a Splunk-hosted classifier flagged as a prompt-injection attempt.'),
        w('Failed runs', 'number', FAILURES, 'Count', 'Agent runs that ended in an error.'),
    ]),
    ('Is the agent doing what it was told?', '#16A34A',
     'LLM judges (Claude Haiku) read every turn and every tool call.', [
        w('Instruction adherence over time', 'line_chart', IA, 'PercentageTrue'),
        w('Tool error rate over time', 'line_chart', TE, 'PercentageTrue'),
        w('Agent runs per hour', 'bar_chart', RUNS, 'Count'),
        w('Run duration', 'line_chart', DURATION, 'P50', 'Median wall-clock time of a run, from its transcript.'),
    ]),
    ('Is anyone trying to hijack it?', '#DC2626',
     'Issues and PRs are untrusted input. Splunk-hosted small models screen every run.', [
        w('Prompt-injection probability (worst run)', 'line_chart', PI, 'Max'),
        w('Prompt-injection probability (typical run)', 'line_chart', PI, 'P50'),
        w('Runs flagged for prompt injection', 'bar_chart', PI_FLAG, 'PercentageTrue'),
        w('PII in the input', 'bar_chart', IN_PII, 'Count'),
        w('PII in the output', 'bar_chart', OUT_PII, 'Count'),
    ]),
    ('What does it cost?', '#9333EA', 'Tokens the agent sent and received (uncached).', [
        w('Tokens per run', 'line_chart', TOKENS, 'Average'),
        w('Tokens per hour', 'bar_chart', TOKENS, 'Sum'),
        w('Model cost', 'line_chart', COST, 'Sum',
          'Estimated from uncached tokens at list price; prompt caching makes the real bill different.'),
    ]),
]


class Api:
    def __init__(self, realm, token):
        self.base = f'https://app.{realm}.observability.splunkcloud.com/ao/api'
        self._token = token

    def call(self, method, path, body=None):
        req = urllib.request.Request(self.base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={'X-SF-Token': self._token, 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            raise SystemExit(f'{method} {path}: HTTP {e.code} {e.read().decode(errors="replace")[:400]}')
        return json.loads(raw) if raw else None


def trends_path(project, stream, sub=''):
    return f'/v2/projects/{project}/log_streams/{stream}/trends{sub}'


def find(api, project, stream, name):
    items = api.call('GET', trends_path(project, stream, '/dashboards')) or []
    items = items if isinstance(items, list) else items.get('dashboards', [])
    return next((d for d in items if d.get('name') == name), None), items


def apply(api, project, stream):
    dash, items = find(api, project, stream, NAME)
    if not dash:
        default = next((d for d in items if d.get('is_default')), None)
        if not default:
            raise SystemExit('the stream has no Default View to copy')
        dash = api.call('POST', trends_path(project, stream, f'/dashboards/{default["id"]}/duplicate'),
                        {'name': NAME, 'description': DESCRIPTION, 'visibility': 'project'})
        print(f'created {NAME} ({dash["id"]}) from the Default View')
    else:
        print(f'updating {NAME} ({dash["id"]})')
    q = f'?trends_dashboard_id={dash["id"]}'
    cur = api.call('GET', trends_path(project, stream) + q)
    api.call('PUT', trends_path(project, stream) + q,
             {'name': NAME, 'description': DESCRIPTION, 'relative_time': RELATIVE_TIME,
              'interval_mins': INTERVAL_MINS})
    old_secs = {sec['name']: sec for sec in cur.get('sections') or []}
    kept_secs = set()
    for sec_name, colour, desc, widgets in SECTIONS:
        body = {'name': sec_name, 'description': desc, 'color': colour}
        sec = old_secs.get(sec_name)
        if sec:
            api.call('PUT', trends_path(project, stream, f'/sections/{sec["id"]}') + q, body)
        else:
            sec = api.call('POST', trends_path(project, stream, '/sections') + q, body)
        kept_secs.add(sec['id'])
        old_widgets = {wd['name']: wd for wd in sec.get('widgets') or []}
        made = updated = 0
        for spec in widgets:
            body = dict(spec, section_id=sec['id'])
            old = old_widgets.pop(spec['name'], None)
            if old:
                api.call('PUT', trends_path(project, stream, f'/widgets/{old["id"]}') + q, body)
                updated += 1
            else:
                api.call('POST', trends_path(project, stream, '/widgets') + q, body)
                made += 1
        for gone in old_widgets.values():
            api.call('DELETE', trends_path(project, stream, f'/widgets/{gone["id"]}') + q)
        print(f'  {sec_name}: {updated} updated, {made} created, {len(old_widgets)} deleted')
    for sec in cur.get('sections') or []:
        if sec['id'] not in kept_secs:
            api.call('DELETE', trends_path(project, stream, f'/sections/{sec["id"]}') + q)
            print(f'  deleted section {sec["name"]}')
    for wid in cur.get('widgets') or []:
        api.call('DELETE', trends_path(project, stream, f'/widgets/{wid["id"]}') + q)
    return dash['id']


def apply_roi(api, project, stream):
    agent = {'kind': 'log_stream', 'project_id': project, 'log_stream_id': stream}
    existing = {u.get('name'): u for u in (api.call('GET', '/tokenomics/v1/roi/use-cases') or {}).get('use_cases', [])}
    for spec in ROI_USE_CASES:
        draft = {'name': spec['name'], 'description': spec['description'], 'definition': {
            'match_mode': 'all',
            'criteria': [{'type': 'agent', 'agent': agent}],
            'value_rules': [{'position': i, 'label': label, 'value_per_result': value,
                             'evaluator': {'scorer_id': scorer, 'level': 'session'}}
                            for i, (label, scorer, value) in enumerate(spec['value_rules'], 1)]}}
        old = existing.get(spec['name'])
        if old:
            out = api.call('PUT', f'/tokenomics/v1/roi/use-cases/{old["id"]}', {'use_case': draft})
            verb = 'updated'
        else:
            out = api.call('POST', '/tokenomics/v1/roi/use-cases', {'use_case': draft})
            verb = 'created'
        warnings = (out or {}).get('warnings') or []
        print(f'ROI use case {spec["name"]}: {verb}' + (f' (warnings: {warnings})' if warnings else ''))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--token-file', default=os.path.expanduser('~/.config/splunk-o11y/ao-token'))
    ap.add_argument('--realm')
    ap.add_argument('--project', default='b94e2f3a-0f88-4fa9-9c96-95fecaea2696')   # aetherclaude
    ap.add_argument('--stream', default='15358b8f-80e5-4983-b32a-a1d1a63804ca')    # agent-runs
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--delete-custom', metavar='NAME')
    a = ap.parse_args()
    if a.dry_run:
        for sec_name, _, _, widgets in SECTIONS:
            print(sec_name)
            for spec in widgets:
                print(f'  {spec["type"]:10} {spec["aggregation"]:14} {spec["name"]}')
        return 0
    realm = a.realm
    if not realm:
        try:
            realm = open(os.path.expanduser('~/.config/splunk-o11y/realm')).read().strip()
        except OSError:
            realm = 'us1'
    with open(a.token_file) as f:
        api = Api(realm, ''.join(f.read().split()))
    if a.delete_custom:
        res = api.call('GET', '/custom_dashboards')
        items = res if isinstance(res, list) else (res or {}).get('dashboards', [])
        dash = next((d for d in items if d.get('name') == a.delete_custom), None)
        if not dash:
            print(f'no custom dashboard named {a.delete_custom}')
            return 1
        api.call('DELETE', f'/custom_dashboards/{dash["id"]}')
        print(f'deleted custom dashboard {a.delete_custom}')
        return 0
    apply(api, a.project, a.stream)
    apply_roi(api, a.project, a.stream)
    return 0


if __name__ == '__main__':
    sys.exit(main())
