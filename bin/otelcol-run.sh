#!/bin/bash
# AetherClaude — run the OpenTelemetry Collector (com.aetherclaude.otelcol).
#
# Runs as _otelcol. Loads the Splunk Observability Cloud ingest token and
# realm from /usr/local/etc/aetherclaude/splunk-o11y.env (root:_otelcol 640,
# unreadable to the agent account), then execs the collector with the repo's
# config. The token reaches the collector only through its environment.
set -euo pipefail

ENV_FILE=/usr/local/etc/aetherclaude/splunk-o11y.env
CONFIG=/Users/Shared/aetherclaude/config/otelcol/config.yaml
OTELCOL=/usr/local/lib/aetherclaude-otel/otelcol

set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
: "${SPLUNK_ACCESS_TOKEN:?missing from $ENV_FILE}"
: "${SPLUNK_REALM:?missing from $ENV_FILE}"

exec "$OTELCOL" --config "$CONFIG"
