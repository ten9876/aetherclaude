#!/usr/bin/env bash
# otel-spans.sh — OpenTelemetry spans for one orchestrator run (sourced by
# run-agent.sh).
#
# A run is one trace in Splunk APM: a root SERVER span for the run (service
# aetherclaude-orchestrator, named by run type), a child span per skill and per
# wrapped step, and below them the Claude Code and DefenseClaw spans. claude -p
# reads TRACEPARENT from its environment and parents its interaction span under
# it; its hooks and Bash tool calls inherit the context in turn.
#
# Spans go as OTLP/JSON to the local OpenTelemetry Collector on loopback. Each
# is posted from a detached background subshell with a short timeout: tracing
# never delays a run, and a failure to emit never changes its outcome.
#
# Use:
#   otel_run_begin                       # once, after LOCK_KEY / AETHER_TRACE_ID are set
#   otel_step "skill review_prs" skill_review_prs "$APP_TOKEN"
#   TRACEPARENT="$(otel_traceparent)" "$TOOL_CLAUDE" -p …
#   otel_run_end "$rc"                   # from the EXIT trap

OTEL_TRACES_URL="${OTEL_TRACES_URL:-http://127.0.0.1:4318/v1/traces}"
OTEL_ORCH_SERVICE="${OTEL_ORCH_SERVICE:-aetherclaude-orchestrator}"

otel_now_ns() {
    local t="${EPOCHREALTIME/[.,]/}"     # microseconds since the epoch
    echo "${t}000"
}

otel_hex() {  # otel_hex BYTES → lowercase hex
    od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'
}

otel_traceparent() {  # empty when no run trace is open
    [ -n "${OTEL_TRACE_ID:-}" ] && [ -n "${OTEL_PARENT_SPAN:-}" ] || return 0
    echo "00-${OTEL_TRACE_ID}-${OTEL_PARENT_SPAN}-01"
}

# otel_emit NAME SPAN_ID PARENT_ID START_NS END_NS KIND RC [key=value ...]
# KIND: 1 internal, 2 server. RC 0 → status OK, otherwise ERROR.
otel_emit() {
    [ -n "${OTEL_TRACE_ID:-}" ] || return 0
    local name="$1" sid="$2" parent="$3" start="$4" end="$5" kind="$6" rc="$7"
    shift 7
    (
        set +e
        body=$(jq -cn \
            --arg tid "$OTEL_TRACE_ID" --arg sid "$sid" --arg parent "$parent" --arg name "$name" \
            --arg start "$start" --arg end "$end" --argjson kind "$kind" --arg rc "$rc" \
            --arg service "$OTEL_ORCH_SERVICE" '
            {resourceSpans: [{
              resource: {attributes: [{key: "service.name", value: {stringValue: $service}}]},
              scopeSpans: [{scope: {name: "aetherclaude.orchestrator"}, spans: [(
                {traceId: $tid, spanId: $sid, name: $name, kind: $kind,
                 startTimeUnixNano: $start, endTimeUnixNano: $end,
                 attributes: ([$ARGS.positional[] | select(index("=") != null) |
                               {key: .[0:index("=")], value: {stringValue: .[index("=") + 1:]}}]
                              + [{key: "exit_code", value: {intValue: ($rc | tonumber? // 1)}}]),
                 status: (if $rc == "0" then {code: 1} else {code: 2, message: ("exit " + $rc)} end)}
                + (if $parent == "" then {} else {parentSpanId: $parent} end))]}]}]}' \
            --args "$@") || exit 0
        curl -s --noproxy '*' -m 3 -o /dev/null -H 'Content-Type: application/json' \
            --data-binary "$body" "$OTEL_TRACES_URL"
    ) </dev/null >/dev/null 2>&1 &
    return 0
}

otel_run_begin() {
    OTEL_TRACE_ID="$(otel_hex 16)"
    OTEL_ROOT_SPAN="$(otel_hex 8)"
    OTEL_PARENT_SPAN="$OTEL_ROOT_SPAN"
    OTEL_RUN_START="$(otel_now_ns)"
    OTEL_OPEN_STEPS=()
    export OTEL_TRACE_ID
}

# otel_step NAME COMMAND [ARGS...] — run COMMAND as a child span of the current
# one. COMMAND runs exactly as it would without the wrapper: under set -e a
# failure still ends the script (the EXIT trap then closes the span as an
# error), and in a `|| …` context its exit status is returned unchanged.
otel_step() {
    local name="$1"; shift
    local sid start prev rc
    sid="$(otel_hex 8)"; start="$(otel_now_ns)"; prev="$OTEL_PARENT_SPAN"
    OTEL_OPEN_STEPS+=("$name|$sid|$prev|$start")
    OTEL_PARENT_SPAN="$sid"
    "$@"
    rc=$?
    OTEL_PARENT_SPAN="$prev"
    unset 'OTEL_OPEN_STEPS[-1]'
    otel_emit "$name" "$sid" "$prev" "$start" "$(otel_now_ns)" 1 "$rc" "aetherclaude.run=${LOCK_KEY:-}"
    return "$rc"
}

# otel_run_end RC — close any step still open (the script died inside it) and
# the run's root span.
otel_run_end() {
    [ -n "${OTEL_TRACE_ID:-}" ] || return 0
    local rc="${1:-0}" now i entry name sid parent start kind step_rc
    now="$(otel_now_ns)"
    step_rc="$rc"; [ "$step_rc" = 0 ] && step_rc=1     # a step left open did not finish
    for (( i=${#OTEL_OPEN_STEPS[@]}-1; i>=0; i-- )); do
        entry="${OTEL_OPEN_STEPS[$i]}"
        IFS='|' read -r name sid parent start <<<"$entry"
        otel_emit "$name" "$sid" "$parent" "$start" "$now" 1 "$step_rc" "aetherclaude.run=${LOCK_KEY:-}"
    done
    OTEL_OPEN_STEPS=()
    kind="${LOCK_KEY%%-*}"
    otel_emit "agent run ${kind:-unknown}" "$OTEL_ROOT_SPAN" "" "$OTEL_RUN_START" "$now" 2 "$rc" \
        "aetherclaude.run=${LOCK_KEY:-}" "aetherclaude.run_type=${kind:-unknown}" \
        "aetherclaude.trace_id=${AETHER_TRACE_ID:-}" "aetherclaude.trigger=${TRIGGER_EVENT:-interval}${TRIGGER_ACTION:+/$TRIGGER_ACTION}"
    OTEL_TRACE_ID=""
}
