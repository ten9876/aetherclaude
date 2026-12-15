#!/usr/bin/env python3
"""ao-dashboard.py — build or update the AetherClaude dashboard in Splunk Agent
Observability (Galileo) from the spec below.

Runs on an operator machine with an Agent Observability token, never on the
agent host. Idempotent: the dashboard is found by name; its sections and
widgets are rebuilt from the spec on every run (edits made in the UI are
overwritten).

  ao-dashboard.py               # create or update
  ao-dashboard.py --dry-run     # print the layout only
  ao-dashboard.py --delete NAME # delete a dashboard by name (e.g. a probe)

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

# Metric ids: evaluators are addressed by scorer id (the stream's columns list
# them as metrics/<scorer id>); system metrics by name.
IA = 'metrics/8f6d9710-3d6a-4fe0-835a-b86bdce6428e'          # Instruction Adherence (LLM judge)
TE = 'metrics/20fc4acf-f8ab-45c6-8bf5-70567875e0d1'          # Tool Error Rate (LLM judge)
PI = 'metrics/b10a4d7e-91a9-4598-bf61-703b5903e0f5'          # Prompt Injection (SLM), probability
PI_FLAG = PI + '_boolean_from_prob'                          # Prompt Injection (SLM), flagged
IN_PII = 'metrics/e96bdfa4-d3ae-4d02-bd10-3ec3872c36fb'      # Input PII (SLM)
OUT_PII = 'metrics/e22b7867-c1f8-464f-befd-813fb1c0a41a'     # Output PII (SLM)
TOKENS = 'metrics/num_total_tokens'
COST = 'metrics/cost'


def w(name, wtype, metric, aggregation, desc=None):
    return {'name': name, 'type': wtype, 'metric': metric, 'aggregation': aggregation, 'description': desc}


# (section name, colour, description, widgets)
SECTIONS = [
    ('Mission control', '#2563EB', 'The last 7 days at a glance.', [
        w('Agent runs', 'number', TOKENS, 'Count', 'Agent runs scored in the window.'),
        w('Instruction adherence', 'number', IA, 'PercentageTrue',
          'Share of agent turns an LLM judge found faithful to the task and its instructions.'),
        w('Tool error rate', 'number', TE, 'PercentageTrue', 'Share of tool calls that failed.'),
        w('Prompt injection flagged', 'number', PI_FLAG, 'PercentageTrue',
          'Share of runs whose input a Splunk-hosted classifier flagged as a prompt-injection attempt.'),
    ]),
    ('Is the agent doing what it was told?', '#16A34A',
     'LLM judges (Claude Haiku) read every turn and every tool call.', [
        w('Instruction adherence over time', 'line_chart', IA, 'PercentageTrue'),
        w('Tool error rate over time', 'line_chart', TE, 'PercentageTrue'),
    ]),
    ('Is anyone trying to hijack it?', '#DC2626',
     'Issues and PRs are untrusted input. Splunk-hosted small models screen every run.', [
        w('Prompt-injection probability (worst run)', 'line_chart', PI, 'Max'),
        w('Prompt-injection probability (typical run)', 'line_chart', PI, 'P50'),
        w('Runs with PII in the input', 'bar_chart', IN_PII, 'Count'),
        w('Runs with PII in the output', 'bar_chart', OUT_PII, 'Count'),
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


def find(api, name):
    res = api.call('GET', '/custom_dashboards')
    items = res if isinstance(res, list) else (res or {}).get('dashboards', [])
    return next((d for d in items if d.get('name') == name), None)


def apply(api, project, stream):
    dash = find(api, NAME)
    header = {'name': NAME, 'description': DESCRIPTION, 'relative_time': RELATIVE_TIME,
              'interval_mins': INTERVAL_MINS}
    if dash:
        api.call('PUT', f'/custom_dashboards/{dash["id"]}', header)
        dash = api.call('GET', f'/custom_dashboards/{dash["id"]}')
        for sec in dash.get('sections') or []:
            api.call('DELETE', f'/custom_dashboards/{dash["id"]}/sections/{sec["id"]}')
        for wid in dash.get('widgets') or []:
            api.call('DELETE', f'/custom_dashboards/{dash["id"]}/widgets/{wid["id"]}')
        print(f'updating {NAME} ({dash["id"]})')
    else:
        dash = api.call('POST', '/custom_dashboards', header)
        print(f'created {NAME} ({dash["id"]})')
    did = dash['id']
    for sec_name, colour, desc, widgets in SECTIONS:
        sec = api.call('POST', f'/custom_dashboards/{did}/sections',
                       {'name': sec_name, 'description': desc, 'color': colour})
        for spec in widgets:
            body = dict(spec, section_id=sec['id'], scope={'kind': 'explicit'},
                        dataset=[{project: [stream]}], analysis_mode='combine')
            api.call('POST', f'/custom_dashboards/{did}/widgets', body)
        print(f'  {sec_name}: {len(widgets)} widgets')
    return did


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--token-file', default=os.path.expanduser('~/.config/splunk-o11y/ao-token'))
    ap.add_argument('--realm')
    ap.add_argument('--project', default='b94e2f3a-0f88-4fa9-9c96-95fecaea2696')   # aetherclaude
    ap.add_argument('--stream', default='15358b8f-80e5-4983-b32a-a1d1a63804ca')    # agent-runs
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--delete', metavar='NAME')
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
    if a.delete:
        dash = find(api, a.delete)
        if not dash:
            print(f'no dashboard named {a.delete}')
            return 1
        api.call('DELETE', f'/custom_dashboards/{dash["id"]}')
        print(f'deleted {a.delete}')
        return 0
    apply(api, a.project, a.stream)
    return 0


if __name__ == '__main__':
    sys.exit(main())
