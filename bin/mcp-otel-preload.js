// mcp-otel-preload.js — start Splunk's OpenTelemetry distribution for the GitHub
// MCP server (node --require). Configured entirely by the environment set in
// mcp-servers.json (bin/mcp-config-otel.py); @splunk/otel resolves through
// NODE_PATH. Any failure is reported on stderr and the server starts without
// tracing: it brokers the agent's GitHub access and must never fail to start
// because of telemetry. Nothing here writes to stdout (the JSON-RPC channel).
'use strict';
try {
    require('@splunk/otel').start();
} catch (e) {
    process.stderr.write(`mcp-otel-preload: tracing off (${e && e.message ? e.message : e})\n`);
}
