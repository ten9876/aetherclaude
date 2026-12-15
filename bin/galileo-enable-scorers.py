#!/usr/bin/env python3
"""galileo-enable-scorers.py — turn on live evaluators for agent runs.

The dashboard forwards every triage/implement/review run to Splunk Agent
Observability (Galileo, now part of Splunk Observability Cloud) as a trace in
the agent-runs Agent Stream (see galileo_forward in tetragon-dashboard.py).
Enabling evaluators on that stream scores each trace server-side as it lands —
continuous evaluation, distinct from the nightly run-eval scorecard.

Two groups:
  guardrail — Splunk-hosted small models (Luna), no model key needed:
              prompt injection, PII and toxicity in inputs and outputs
  quality   — LLM judges (instruction adherence, tool errors, action
              advancement per run, action completion and efficiency per
              session). These need an
              LLM integration in Agent Observability (a provider API key), so
              they are enabled only with SPLUNK_AO_LLM_EVALUATORS=1.

The judges' model and number of judges belong to the scorer version, not to
the stream: this script enables evaluators by name, which takes each scorer's
latest version (POST /scorers/{id}/version/preset creates one). The judges run
as the identity that owns the stream, so the LLM integration must be shared
with that identity and selected for it.

Env: SPLUNK_AO_O11Y_TOKEN, SPLUNK_AO_REALM, SPLUNK_AO_PROJECT,
SPLUNK_AO_AGENT_STREAM. On the sandboxed box this runs with HTTPS_PROXY set
(tinyproxy egress), as the dashboard and eval plists provide. Best-effort:
never fails the caller.
"""
import os
import sys

GUARDRAIL = ['prompt_injection_luna', 'input_pii', 'output_pii', 'input_toxicity_luna', 'output_toxicity_luna']
# agentic_session_success is Action Completion, judged once per session (one
# issue or PR); the ROI use case in ao-dashboard.py credits value against it.
# agentic_workflow_success (Action Advancement) judges each run, and
# agent_efficiency each session.
QUALITY = ['instruction_adherence', 'tool_error_rate', 'agentic_session_success',
           'agentic_workflow_success', 'agent_efficiency']


def main():
    project = os.environ.get('SPLUNK_AO_PROJECT', 'aetherclaude')
    stream = os.environ.get('SPLUNK_AO_AGENT_STREAM', 'agent-runs')
    if not os.environ.get('SPLUNK_AO_O11Y_TOKEN'):
        print('galileo-enable-scorers: no SPLUNK_AO_O11Y_TOKEN — skipping', file=sys.stderr)
        return 0
    evaluators = GUARDRAIL + (QUALITY if os.environ.get('SPLUNK_AO_LLM_EVALUATORS') == '1' else [])
    try:
        from splunk_ao.agent_streams import enable_evaluators
        enable_evaluators(project_name=project, agent_stream_name=stream, metrics=evaluators)
        print(f'enabled {len(evaluators)} evaluators on {project}/{stream}: {", ".join(evaluators)}')
        if evaluators == GUARDRAIL:
            print('  quality evaluators (LLM judges) off: set SPLUNK_AO_LLM_EVALUATORS=1 once an '
                  'LLM integration exists')
        return 0
    except Exception as e:
        # Fail-open: enabling evaluators is best-effort setup, never a hard gate.
        print(f'galileo-enable-scorers: could not enable ({e})', file=sys.stderr)
        return 0


if __name__ == '__main__':
    sys.exit(main())
