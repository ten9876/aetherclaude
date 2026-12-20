#!/usr/bin/env python3
"""mcp-config-otel.py — point the GitHub MCP server at the OpenTelemetry preload.

When Splunk's OpenTelemetry distribution for Node is installed (scripts/deploy.sh
installs config/node-otel/ to /Users/Shared/aetherclaude/node-otel), the
aetherclaude-github entry in the agent's mcp-servers.json is started with
`node --require bin/mcp-otel-preload.js` and the environment below; otherwise
it is started plainly. Idempotent; other servers and other env keys are left
alone. The file keeps its owner and mode. Run as root by deploy.

  mcp-config-otel.py            # apply
  mcp-config-otel.py --check    # print the state, change nothing
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from ac_host import HOST

MCP_PATH = os.environ.get('AETHERCLAUDE_MCP_CONFIG', f'{HOST["AC_HOME"]}/.claude/mcp-servers.json')
NODE_OTEL = os.environ.get('AETHERCLAUDE_NODE_OTEL', f'{HOST["AC_ROOT"]}/node-otel/node_modules')
SERVER_NAME = 'aetherclaude-github'
SERVER_JS = f'{HOST["AC_BIN"]}/github-mcp-server.js'
PRELOAD_JS = f'{HOST["AC_BIN"]}/mcp-otel-preload.js'

OTEL_ENV = {
    'NODE_PATH': NODE_OTEL,
    'OTEL_SERVICE_NAME': 'aetherclaude-github-mcp',
    'OTEL_EXPORTER_OTLP_ENDPOINT': 'http://127.0.0.1:4318',
    'OTEL_EXPORTER_OTLP_PROTOCOL': 'http/protobuf',
    'OTEL_LOGS_EXPORTER': 'none',
    'SPLUNK_METRICS_ENABLED': 'false',
    'SPLUNK_PROFILER_ENABLED': 'false',
    # Only the http/https instrumentation (the GitHub calls); nothing else.
    'OTEL_INSTRUMENTATION_COMMON_DEFAULT_ENABLED': 'false',
    'OTEL_INSTRUMENTATION_HTTP_ENABLED': 'true',
    'OTEL_BSP_SCHEDULE_DELAY': '1000',
}


def installed():
    return os.path.isfile(os.path.join(NODE_OTEL, '@splunk', 'otel', 'package.json'))


def desired_entry(entry, on):
    entry = dict(entry)
    entry['command'] = HOST['TOOL_NODE']
    entry['args'] = (['--require', PRELOAD_JS] if on else []) + [SERVER_JS]
    env = {k: v for k, v in (entry.get('env') or {}).items() if k not in OTEL_ENV}
    if on:
        env.update(OTEL_ENV)
    if env:
        entry['env'] = env
    else:
        entry.pop('env', None)
    return entry


def write_preserving(path, data):
    st = os.stat(path)
    fd, tmp = tempfile.mkstemp(prefix='.mcp-servers.', dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, indent=2)
            f.write('\n')
        os.chmod(tmp, st.st_mode & 0o7777)
        if os.geteuid() == 0:
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def main(argv):
    with open(MCP_PATH) as f:
        cfg = json.load(f)
    servers = cfg.get('mcpServers') or {}
    if SERVER_NAME not in servers:
        print(f'mcp-config-otel: no {SERVER_NAME} server in {MCP_PATH}; nothing to do')
        return 0
    on = installed()
    new = desired_entry(servers[SERVER_NAME], on)
    state = 'tracing on' if on else 'tracing off (node-otel not installed)'
    if new == servers[SERVER_NAME]:
        print(f'mcp-config-otel: {SERVER_NAME} unchanged, {state}')
        return 0
    if '--check' in argv:
        print(f'mcp-config-otel: {SERVER_NAME} would change, {state}')
        return 0
    servers[SERVER_NAME] = new
    write_preserving(MCP_PATH, cfg)
    print(f'mcp-config-otel: {SERVER_NAME} updated, {state}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
