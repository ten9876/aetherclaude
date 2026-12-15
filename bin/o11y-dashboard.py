#!/usr/bin/env python3
"""o11y-dashboard.py — build or update the AetherClaude dashboard in Splunk
Observability Cloud from the chart specs below.

Runs on an operator machine with an API-scope access token, never on the
agent host. Idempotent: the dashboard group, the dashboard and each chart are
found by name and updated in place; charts dropped from the spec are deleted.
The detectors below are created or updated the same way, without notifications.

  o11y-dashboard.py                      # create or update
  o11y-dashboard.py --dry-run            # print the layout only
  o11y-dashboard.py --validate           # run every chart program for the last hour

Env / flags: --token-file (default ~/.config/splunk-o11y/api-token), --realm
(default: ~/.config/splunk-o11y/realm, else us1).

Metric sources: the dashboard's OTLP export (aetherclaude.*, every 60 s; see
otel_metrics_snapshot in tetragon-dashboard.py), DefenseClaw (defenseclaw.*)
and the collector's host metrics, all through the local OpenTelemetry Collector.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

GROUP = 'AetherClaude'
DASHBOARD = 'AetherClaude overview'
DESCRIPTION = ('Posture, agent activity and the security rings of the AetherClaude '
               'agent host. Built by bin/o11y-dashboard.py; edits made in the UI are '
               'overwritten on the next run.')

H = 3_600_000
DAY = 24 * H
WEEK = 7 * DAY

RED, YELLOW, GREEN = 16, 18, 20
RINGS = ('r1 firewall (pf), r2 egress proxy, r3 OS telemetry, r4 sandbox, r5 tool deny '
         'list, r6 scanners, r7 MCP server, r8 validation, r9 human review')


_CC = "filter('service.name', 'aetherclaude-agent')"


def _labels(*names):
    return [{'label': lab, 'displayName': name} for lab, name in names]


def single(name, program, labels, scale=None, desc='', time_range=15 * 60_000, suffix=None):
    opts = {'type': 'SingleValue', 'secondaryVisualization': 'Sparkline',
            'maximumPrecision': 3, 'time': {'type': 'relative', 'range': time_range},
            'publishLabelOptions': _labels(*labels),
            'noDataOptions': {'noDataMessage': 'No data in the last few minutes.'}}
    if suffix:
        for p in opts['publishLabelOptions']:
            p['valueSuffix'] = suffix
    if scale:
        opts['colorBy'] = 'Scale'
        opts['colorScale2'] = scale
    else:
        opts['colorBy'] = 'Dimension'
    return {'name': name, 'description': desc, 'programText': program, 'options': opts}


def series(name, program, labels, desc='', plot='LineChart', time_range=DAY, stacked=False,
           legend_dim=None):
    opts = {'type': 'TimeSeriesChart', 'defaultPlotType': plot, 'stacked': stacked,
            'colorBy': 'Dimension' if legend_dim else 'Metric',
            'time': {'type': 'relative', 'range': time_range},
            'publishLabelOptions': _labels(*labels),
            'noDataOptions': {'noDataMessage': 'No data in this window.'}}
    if legend_dim:
        opts['onChartLegendOptions'] = {'showLegend': True, 'dimensionInLegend': legend_dim}
    return {'name': name, 'description': desc, 'programText': program, 'options': opts}


def listing(name, program, labels, scale=None, desc='', sort_by='-value', show=()):
    opts = {'type': 'List', 'sortBy': sort_by, 'maximumPrecision': 3,
            'secondaryVisualization': 'None', 'time': {'type': 'relative', 'range': 15 * 60_000},
            'publishLabelOptions': _labels(*labels),
            'legendOptions': {'fields': [{'property': p, 'enabled': True} for p in show] + [
                {'property': p, 'enabled': False} for p in ('sf_originatingMetric', 'sf_metric')]}}
    if scale:
        opts['colorBy'] = 'Scale'
        opts['colorScale2'] = scale
    else:
        opts['colorBy'] = 'Dimension'
    return {'name': name, 'description': desc, 'programText': program, 'options': opts}


def per_hour(metric, label):
    """Hourly increase of a cumulative gauge that resets (log rotation, restart):
    deltas below zero are the resets and are dropped."""
    return f"{label} = data('{metric}').delta().above(0, inclusive=True).sum(over='1h').publish(label='{label}')"


# Rows of (chart, width); widths sum to 12. Height per row in grid units.
ROWS = [
    (1, [
        (single('Posture score',
                "A = data('aetherclaude.posture.score').publish(label='A')",
                [('A', 'Posture')],
                scale=[{'gte': 90, 'paletteIndex': GREEN}, {'gte': 70, 'lt': 90, 'paletteIndex': YELLOW},
                       {'lt': 70, 'paletteIndex': RED}],
                desc='Weighted mean of the nine ring scores (green 100, yellow 60, red 0).'), 3),
        (single('Proxy denials (24 h)',
                "A = data('aetherclaude.r2_denied').publish(label='A')",
                [('A', 'Denied requests')],
                scale=[{'lte': 0, 'paletteIndex': GREEN}, {'gt': 0, 'lte': 10, 'paletteIndex': YELLOW},
                       {'gt': 10, 'paletteIndex': RED}],
                desc='Requests the egress proxy refused in the last 24 hours (same bands as ring r2).'), 3),
        (single('Agent security findings (24 h)',
                "A = data('aetherclaude.r6_findings_24h').publish(label='A')",
                [('A', 'Findings')],
                scale=[{'lte': 0, 'paletteIndex': GREEN}, {'gt': 0, 'paletteIndex': YELLOW}],
                desc='Scanner findings on agent output in the last 24 hours.'), 3),
        (single('DefenseClaw gateway uptime',
                "A = (data('defenseclaw.process.uptime_seconds').max() / 3600).publish(label='A')",
                [('A', 'Uptime')], suffix=' h',
                desc='Hours since the gateway last started. A drop to zero is a restart; no data means it is down.'), 3),
    ]),
    (2, [
        (listing('Ring health',
                 "A = data('aetherclaude.ring.health').min(by=['ring']).publish(label='A')",
                 [('A', 'Health')], sort_by='+ring', show=('ring',),
                 scale=[{'gte': 100, 'paletteIndex': GREEN}, {'gte': 60, 'lt': 100, 'paletteIndex': YELLOW},
                        {'lt': 60, 'paletteIndex': RED}],
                 desc=f'100 green, 60 yellow, 0 red. {RINGS}.'), 4),
        (series('Posture score (7 days)',
                "A = data('aetherclaude.posture.score').publish(label='A')",
                [('A', 'Posture')], time_range=WEEK), 8),
    ]),
    (2, [
        (series('Firewall and egress proxy',
                per_hour('aetherclaude.r1_packets_blocked', 'A') + "\n"
                + "B = data('aetherclaude.r2_denied').publish(label='B')\n"
                + per_hour('aetherclaude.r2_allowed', 'C'),
                [('A', 'pf blocks per hour'), ('B', 'Proxy denials, rolling 24 h'),
                 ('C', 'Proxy requests allowed per hour')],
                desc='pf counts packets the agent user may not send; the proxy counts refused domains.'), 6),
        (series('Agent activity',
                "A = data('aetherclaude.agent_running').publish(label='A')",
                [('A', 'Agent running (0/1)')], plot='AreaChart'), 6),
    ]),
    (2, [
        (series('PR blast radius (24 h)',
                "A = data('aetherclaude.blast_radius.prs_24h').sum(by=['state']).publish(label='A')",
                [('A', 'PRs')], plot='AreaChart', stacked=True, legend_dim='state', time_range=WEEK,
                desc='PR reviews in the last 24 hours by blast-radius state (above = over the p75 threshold).'), 4),
        (series('Antares verdicts (24 h)',
                "A = data('aetherclaude.antares.runs_24h', filter=not filter('state', 'detect'))"
                ".sum(by=['state']).publish(label='A')",
                [('A', 'Runs')], plot='AreaChart', stacked=True, legend_dim='state', time_range=WEEK,
                desc='PR detector runs in the last 24 hours by verdict.'), 4),
        (series('Validation runs per hour',
                per_hour('aetherclaude.r8_validation_passed', 'A') + "\n"
                + per_hour('aetherclaude.r8_validation_failed', 'B'),
                [('A', 'Passed'), ('B', 'Failed')], plot='ColumnChart', time_range=WEEK), 4),
    ]),
    (2, [
        (series('Security findings (24 h)',
                "A = data('aetherclaude.r6_findings_24h').publish(label='A')\n"
                "B = data('aetherclaude.r6_pr_findings_24h').publish(label='B')",
                [('A', 'Agent output'), ('B', 'Pull requests')], time_range=WEEK), 6),
        (series('Scanner threat counts',
                "A = data('aetherclaude.r6_prompt_threats').publish(label='A')\n"
                "B = data('aetherclaude.r6_mcp_threats').publish(label='B')\n"
                "C = data('aetherclaude.r6_skill_findings').publish(label='C')\n"
                "D = data('aetherclaude.r6_aibom_vulns').publish(label='D')",
                [('A', 'Prompt threats'), ('B', 'MCP tools flagged'), ('C', 'Skill findings'),
                 ('D', 'AI BOM vulnerabilities')], time_range=WEEK), 6),
    ]),
    (2, [
        (series('MCP server operations per hour',
                per_hour('aetherclaude.r7_mcp_ops', 'A') + "\n"
                + per_hour('aetherclaude.r7_blocked', 'B') + "\n"
                + per_hour('aetherclaude.r7_rate_limited', 'C'),
                [('A', 'Operations'), ('B', 'Blocked'), ('C', 'Rate limited')], plot='ColumnChart'), 6),
        (series('DefenseClaw hook events per hour',
                "A = data('defenseclaw.connector.hook.outcome')"
                ".sum(by=['defenseclaw.metric.event_type', 'defenseclaw.metric.action'])"
                ".sum(over='1h').publish(label='A')",
                [('A', 'Events')], legend_dim='defenseclaw.metric.event_type'), 6),
    ]),
    (2, [
        (series('Agent tool calls per hour (DefenseClaw)',
                "A = data('defenseclaw.tool.calls').sum(by=['gen_ai.tool.name']).sum(over='1h').publish(label='A')",
                [('A', 'Calls')], legend_dim='gen_ai.tool.name'), 6),
        (series('DefenseClaw admission decisions per hour',
                "A = data('defenseclaw.admission.decisions')"
                ".sum(by=['defenseclaw.metric.decision', 'defenseclaw.metric.target_type'])"
                ".sum(over='1h').publish(label='A')",
                [('A', 'Decisions')], plot='ColumnChart', legend_dim='defenseclaw.metric.decision'), 6),
    ]),
    # Claude Code's own telemetry from agent runs (OpenTelemetry, service
    # aetherclaude-agent). The agent signs in with a subscription, so cost is
    # Claude Code's list-price estimate, not a bill.
    (2, [
        (series('Claude Code sessions per hour',
                f"A = data('claude_code.session.count', filter={_CC}).sum().sum(over='1h').publish(label='A')",
                [('A', 'Sessions')], plot='ColumnChart', time_range=WEEK,
                desc='Claude Code invocations by the agent (one per skill run).'), 4),
        (series('Claude Code tokens per hour, by type',
                f"A = data('claude_code.token.usage', filter={_CC}).sum(by=['type']).sum(over='1h').publish(label='A')",
                [('A', 'Tokens')], plot='AreaChart', stacked=True, legend_dim='type', time_range=WEEK,
                desc='input, output, cacheRead and cacheCreation tokens.'), 8),
    ]),
    (2, [
        (series('Claude Code estimated cost per hour, by model',
                f"A = data('claude_code.cost.usage', filter={_CC}).sum(by=['model']).sum(over='1h').publish(label='A')",
                [('A', 'USD (list price)')], plot='ColumnChart', legend_dim='model', time_range=WEEK,
                desc="Claude Code's own estimate at API list prices; the agent runs on a subscription."), 6),
        (series('Claude Code active time per hour',
                f"A = (data('claude_code.active_time.total', filter={_CC}).sum().sum(over='1h') / 60).publish(label='A')",
                [('A', 'Minutes')], plot='ColumnChart', time_range=WEEK), 6),
    ]),
    # Splunk APM: service.request is the histogram APM computes from the server
    # spans of the orchestrator (one per agent run), the GitHub MCP server (one
    # per tool call) and the dashboard (one per HTTP request). Durations are ns.
    (2, [
        (series('APM requests per hour, by service',
                "A = histogram('service.request').count(by=['sf_service']).sum(over='1h').publish(label='A')",
                [('A', 'Requests')], plot='ColumnChart', stacked=True, legend_dim='sf_service', time_range=WEEK,
                desc='Agent runs (aetherclaude-orchestrator), GitHub MCP tool calls (aetherclaude-github-mcp) '
                     'and dashboard requests (aetherclaude-dashboard).'), 6),
        (series('APM error rate, by service (%)',
                "E = histogram('service.request', filter=filter('sf_error', 'true')).count(by=['sf_service']).sum(over='1h')\n"
                "T = histogram('service.request').count(by=['sf_service']).sum(over='1h')\n"
                "A = (E / T * 100).publish(label='A')",
                [('A', 'Error %')], legend_dim='sf_service', time_range=WEEK,
                desc='Share of requests that ended in an error, over the last hour. No line means no errors.'), 6),
    ]),
    (2, [
        (series('APM p90 latency, by service (s)',
                "A = (histogram('service.request').percentile(pct=90, by=['sf_service']) / 1e9).publish(label='A')",
                [('A', 'p90 seconds')], legend_dim='sf_service', time_range=WEEK), 6),
        (series('Agent run duration (min)',
                "R = histogram('service.request', filter=filter('sf_service', 'aetherclaude-orchestrator'))\n"
                "A = (R.percentile(pct=50) / 6e10).publish(label='A')\n"
                "B = (R.percentile(pct=90) / 6e10).publish(label='B')",
                [('A', 'Median'), ('B', 'p90')], time_range=WEEK,
                desc='Wall-clock time of an orchestrator run, from its root span.'), 6),
    ]),
    (2, [
        (series('Agent host: CPU, memory, disk',
                "A = data('cpu.utilization').mean().publish(label='A')\n"
                "B = data('memory.utilization').mean().publish(label='B')\n"
                "C = data('disk.summary_utilization').max().publish(label='C')",
                [('A', 'CPU %'), ('B', 'Memory %'), ('C', 'Disk %')]), 12),
    ]),
]


# Detectors: alerts shown in Splunk's Alerts page. No notification targets —
# add them in the UI or here when wanted. Found by name, like the charts.
# The silence detectors watch one aggregated series: every gateway restart starts
# a new series (new service.instance.id) and leaves the old one silent.
_NOT_REPORTING = "from signalfx.detectors.not_reporting import not_reporting\n"


def detector(name, program, label, severity, desc):
    return {'name': name, 'description': desc, 'programText': program, 'tags': ['aetherclaude'],
            'rules': [{'detectLabel': label, 'severity': severity, 'description': desc,
                       'notifications': [], 'disabled': False}]}


DETECTORS = [
    detector('AetherClaude: posture below 70',
             "A = data('aetherclaude.posture.score').publish(label='A', enable=False)\n"
             "detect(when(A < 70, lasting='10m'), off=when(A >= 70, lasting='10m')).publish('Posture below 70')",
             'Posture below 70', 'Major',
             'The posture score has been below 70 for 10 minutes: one or more rings are red.'),
    detector('AetherClaude: ring red',
             "H = data('aetherclaude.ring.health').min(by=['ring']).publish(label='H', enable=False)\n"
             "detect(when(H < 1, lasting='10m'), off=when(H >= 1, lasting='10m')).publish('Ring red')",
             'Ring red', 'Major',
             'A ring has been red for 10 minutes (one alert per ring). The ring dimension names it.'),
    detector('AetherClaude: DefenseClaw blocked an agent action',
             "A = data('defenseclaw.connector.hook.outcome', "
             "filter=not filter('defenseclaw.metric.action', 'allow') "
             "or filter('defenseclaw.metric.would_block', 'true')).sum().publish(label='A', enable=False)\n"
             "detect(when(A > 0), off=when(A < 1, lasting='15m')).publish('DefenseClaw blocked an agent action')",
             'DefenseClaw blocked an agent action', 'Major',
             'A DefenseClaw hook blocked (or, in observe mode, would have blocked) something the agent tried to do.'),
    detector('AetherClaude: DefenseClaw hook latency high',
             "A = data('defenseclaw.connector.hook.latency_max').max().publish(label='A', enable=False)\n"
             "detect(when(A > 1000, lasting='10m'), off=when(A < 500, lasting='10m')).publish('DefenseClaw hook latency high')",
             'DefenseClaw hook latency high', 'Minor',
             'DefenseClaw hook checks have taken over 1 s for 10 minutes; every agent tool call waits on them '
             '(normally about 25-50 ms on average, 240 ms at worst).'),
    # APM (Splunk APM computes service.request for the server spans the
    # orchestrator, the GitHub MCP server and the dashboard emit).
    detector('AetherClaude: agent runs failing',
             "A = histogram('service.request', filter=filter('sf_service', 'aetherclaude-orchestrator') "
             "and filter('sf_error', 'true')).count().publish(label='A', enable=False)\n"
             "detect(when(A > 0), off=when(A < 1, lasting='30m')).publish('Agent run failed')",
             'Agent run failed', 'Major',
             'An orchestrator run ended in an error (non-zero exit). The trace shows which skill or step failed.'),
    detector('AetherClaude: GitHub MCP tool errors',
             "A = histogram('service.request', filter=filter('sf_service', 'aetherclaude-github-mcp') "
             "and filter('sf_error', 'true')).count().publish(label='A', enable=False)\n"
             "detect(when(A > 0), off=when(A < 1, lasting='30m')).publish('GitHub MCP tool error')",
             'GitHub MCP tool error', 'Minor',
             'An MCP tool call failed against GitHub (API or proxy error). Rate limits and content blocks are not errors.'),
    detector('AetherClaude: dashboard errors',
             "A = histogram('service.request', filter=filter('sf_service', 'aetherclaude-dashboard') "
             "and filter('sf_error', 'true')).count().publish(label='A', enable=False)\n"
             "detect(when(A > 0), off=when(A < 1, lasting='30m')).publish('Dashboard request error')",
             'Dashboard request error', 'Minor',
             'The orchestrator dashboard answered a request with a 5xx or raised an exception.'),
    detector('AetherClaude: DefenseClaw gateway silent',
             _NOT_REPORTING
             + "not_reporting.detector(stream=data('defenseclaw.process.uptime_seconds').max(), "
               "resource_identifier=None, duration='10m').publish('DefenseClaw gateway silent')",
             'DefenseClaw gateway silent', 'Critical',
             'No DefenseClaw gateway metrics for 10 minutes: the gateway, the collector or the host is down.'),
    {'name': 'AetherClaude: dashboard not answering',
     'description': "The collector's HTTP check of the dashboard (every 30 s) has not had a 2xx answer.",
     'tags': ['aetherclaude'],
     'programText': _NOT_REPORTING
     + "S = data('httpcheck.status', filter=filter('http.url', 'http://127.0.0.1:8080/') "
       "and filter('http.status_class', '2xx')).max().publish(label='S', enable=False)\n"
       "detect(when(S < 1, lasting='1m'), off=when(S >= 1, lasting='2m')).publish('Dashboard not answering')\n"
       "not_reporting.detector(stream=S, resource_identifier=None, duration='2m').publish('Dashboard check silent')",
     'rules': [
         {'detectLabel': 'Dashboard not answering', 'severity': 'Critical', 'notifications': [], 'disabled': False,
          'description': 'The dashboard answered with something other than 2xx for a minute.'},
         {'detectLabel': 'Dashboard check silent', 'severity': 'Critical', 'notifications': [], 'disabled': False,
          'description': 'No successful HTTP check of the dashboard for 2 minutes (connection refused or reset, '
                         'or the collector is down).'}]},
    detector('AetherClaude: dashboard metrics stopped',
             _NOT_REPORTING
             + "not_reporting.detector(stream=data('aetherclaude.posture.score').max(), "
               "resource_identifier=None, duration='10m').publish('Dashboard metrics stopped')",
             'Dashboard metrics stopped', 'Critical',
             'No posture score for 10 minutes: the dashboard, the collector or the host is down.'),
]


def layout():
    """[(chart_spec, row, column, width, height)] — checks each row fills 12 columns."""
    out, row = [], 0
    for height, charts in ROWS:
        col = 0
        for spec, width in charts:
            out.append((spec, row, col, width, height))
            col += width
        if col != 12:
            raise ValueError(f'row {row} is {col} columns wide, not 12')
        row += height
    names = [s['name'] for s, *_ in out]
    if len(names) != len(set(names)):
        raise ValueError('chart names must be unique (they are the update key)')
    return out


class Api:
    def __init__(self, realm, token):
        self.base = f'https://api.{realm}.observability.splunkcloud.com'
        self.stream = f'https://stream.{realm}.observability.splunkcloud.com'
        self._token = token

    def call(self, method, path, body=None, query=None):
        url = self.base + path + ('?' + urllib.parse.urlencode(query) if query else '')
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            'X-SF-Token': self._token, 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors='replace')[:500]
            raise SystemExit(f'{method} {path}: HTTP {e.code} {detail}')
        return json.loads(raw) if raw else None

    def execute(self, program, start_ms, stop_ms, resolution_ms=60_000):
        """Run a SignalFlow program once. Returns ({series label: [(time_ms, value)]},
        error text); a series label is its stream label plus its dimensions."""
        q = urllib.parse.urlencode({'start': start_ms, 'stop': stop_ms, 'resolution': resolution_ms,
                                    'immediate': 'true'})
        req = urllib.request.Request(f'{self.stream}/v2/signalflow/execute?{q}', data=program.encode(),
                                     method='POST', headers={'X-SF-Token': self._token,
                                                             'Content-Type': 'text/plain'})
        names, points, errors = {}, {}, []
        event, buf = None, []

        def dispatch():
            if not buf:
                return
            try:
                msg = json.loads('\n'.join(buf))
            except ValueError:
                return
            if event == 'metadata':
                props = msg.get('properties', {})
                dims = {k: v for k, v in props.items()
                        if (not k.startswith('sf_') or k in ('sf_service', 'sf_error')) and k not in (
                            'host.name', 'os.type', 'deployment.environment', 'service.name', 'computationId',
                            'service.namespace', 'sf_application', 'sf_environment')}
                label = props.get('sf_streamLabel', '?')
                names[msg.get('tsId')] = label + (' ' + json.dumps(dims, sort_keys=True) if dims else '')
            elif event == 'data':
                for d in msg.get('data', []):
                    if d.get('value') is not None:
                        points.setdefault(d['tsId'], []).append((msg.get('logicalTimestampMs'), d['value']))
            elif event in ('error', 'control-message') and (msg.get('errors') or event == 'error'):
                errors.append(json.dumps(msg.get('errors') or msg)[:300])

        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                for line in r:
                    line = line.decode(errors='replace').rstrip('\r\n')
                    if not line:
                        dispatch()
                        event, buf = None, []
                    elif line.startswith('event:'):
                        event = line.split(':', 1)[1].strip()
                    elif line.startswith('data:'):
                        buf.append(line[5:])
                dispatch()
        except urllib.error.HTTPError as e:
            errors.append(f'HTTP {e.code} {e.read().decode(errors="replace")[:300]}')
        return {names.get(ts, ts): pts for ts, pts in points.items()}, '; '.join(errors)


def find_group(api):
    res = api.call('GET', '/v2/dashboardgroup', query={'name': GROUP, 'limit': 50})
    for g in (res or {}).get('results', []):
        if g.get('name') == GROUP:
            return g
    return None


def ensure_dashboard(api):
    group = find_group(api)
    if group is None:
        group = api.call('POST', '/v2/dashboardgroup', {
            'name': GROUP, 'description': 'AetherClaude agent host and its security controls.'})
        print(f'created dashboard group {GROUP} ({group["id"]})')
    dashboards = [api.call('GET', f'/v2/dashboard/{d}') for d in group.get('dashboards', [])]
    for d in dashboards:
        if d.get('name') == DASHBOARD:
            return d
    # A new group comes with one empty default dashboard: take it over.
    for d in dashboards:
        if not d.get('charts'):
            return d
    return api.call('POST', '/v2/dashboard', {'name': DASHBOARD, 'groupId': group['id'], 'charts': []})


def apply(api):
    plan = layout()
    dash = ensure_dashboard(api)
    existing = {}
    for c in dash.get('charts') or []:
        chart = api.call('GET', f'/v2/chart/{c["chartId"]}')
        existing.setdefault(chart.get('name'), chart['id'])
    placed = []
    for spec, row, col, width, height in plan:
        cid = existing.pop(spec['name'], None)
        if cid:
            api.call('PUT', f'/v2/chart/{cid}', spec)
            verb = 'updated'
        else:
            cid = api.call('POST', '/v2/chart', spec)['id']
            verb = 'created'
        print(f'  {verb:7} {spec["name"]}')
        placed.append({'chartId': cid, 'row': row, 'column': col, 'width': width, 'height': height})
    dash.update({'name': DASHBOARD, 'description': DESCRIPTION, 'charts': placed})
    dash = api.call('PUT', f'/v2/dashboard/{dash["id"]}', dash)
    for name, cid in existing.items():
        api.call('DELETE', f'/v2/chart/{cid}')
        print(f'  deleted {name}')
    print(f'dashboard {DASHBOARD}: {len(placed)} charts, id {dash["id"]}')
    print(f'https://app.{api.base.split(".")[1]}.observability.splunkcloud.com/#/dashboard/{dash["id"]}')


def find_detector(api, name):
    res = api.call('GET', '/v2/detector', query={'name': name, 'limit': 50})
    for d in (res or {}).get('results', []):
        if d.get('name') == name:
            return d
    return None


def apply_detectors(api):
    for spec in DETECTORS:
        api.call('POST', '/v2/detector/validate', spec)
        existing = find_detector(api, spec['name'])
        if existing:
            body = dict(existing)
            body.update(spec)
            api.call('PUT', f'/v2/detector/{existing["id"]}', body)
            print(f'  updated detector {spec["name"]}')
        else:
            d = api.call('POST', '/v2/detector', spec)
            print(f'  created detector {spec["name"]} ({d["id"]})')


def validate(api, hours=2):
    """Run each chart's program over the last few hours and print the latest
    value of every series it publishes."""
    now = int(time.time() * 1000)
    bad = 0
    for spec, *_ in layout():
        series_pts, err = api.execute(spec['programText'], now - hours * H, now)
        if err:
            bad += 1
            print(f'  {spec["name"]}: ERROR {err}')
            continue
        print(f'  {spec["name"]}: {len(series_pts)} series' + ('' if series_pts else f' (no data in {hours} h)'))
        for label, pts in sorted(series_pts.items())[:8]:
            print(f'      {label}: latest {pts[-1][1]:g} ({len(pts)} points)')
    for spec in DETECTORS:
        api.call('POST', '/v2/detector/validate', spec)
        print(f'  detector {spec["name"]}: valid')
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--token-file', default=os.path.expanduser('~/.config/splunk-o11y/api-token'))
    ap.add_argument('--realm')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--validate', action='store_true')
    a = ap.parse_args()
    plan = layout()
    if a.dry_run:
        for spec, row, col, width, height in plan:
            print(f'row {row:2} col {col:2} {width:2}x{height}  {spec["name"]}')
        return 0
    realm = a.realm
    if not realm:
        try:
            realm = open(os.path.expanduser('~/.config/splunk-o11y/realm')).read().strip()
        except OSError:
            realm = 'us1'
    with open(a.token_file) as f:
        token = ''.join(f.read().split())
    api = Api(realm, token)
    if a.validate:
        return 1 if validate(api) else 0
    apply(api)
    apply_detectors(api)
    return 0


if __name__ == '__main__':
    sys.exit(main())
