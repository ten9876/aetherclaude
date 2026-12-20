"""Tests for bin/mcp-config-otel.py.

Run: python3 tests/test_mcp_config_otel.py
Exits non-zero on any failure with a one-line summary per case.

The invariants under test: with the Node distribution installed, the GitHub
MCP server is started through the preload with the OpenTelemetry environment;
without it, plainly; other servers and other env keys are untouched; re-running
changes nothing; the file keeps its mode.
"""
import json
import os
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, '..', 'bin', 'mcp-config-otel.py')
sys.path.insert(0, os.path.dirname(SCRIPT))
from ac_host import HOST
_FAILED = []


def check(name, cond, detail=''):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ('' if cond else f' — {detail}'))
    if not cond:
        _FAILED.append(name)


def run(cfg_path, node_otel, *args):
    env = dict(os.environ, AETHERCLAUDE_MCP_CONFIG=cfg_path, AETHERCLAUDE_NODE_OTEL=node_otel)
    return subprocess.run([sys.executable, SCRIPT, *args], env=env, capture_output=True, text=True, timeout=30)


def main():
    d = tempfile.mkdtemp()
    cfg_path = os.path.join(d, 'mcp-servers.json')
    original = {'mcpServers': {
        'aetherclaude-github': {'command': HOST['TOOL_NODE'], 'args': [f'{HOST["AC_BIN"]}/github-mcp-server.js'],
                                'env': {'KEEP_ME': '1'}},
        'codegraph': {'command': '/Users/Shared/aetherclaude/bin/codegraph-mcp.py'}}}
    with open(cfg_path, 'w') as f:
        json.dump(original, f)
    os.chmod(cfg_path, 0o600)
    node_otel = os.path.join(d, 'node_modules')

    p = run(cfg_path, node_otel)
    cfg = json.load(open(cfg_path))
    check('not installed: plain start, untouched', 'unchanged' in p.stdout and cfg == original, p.stdout + p.stderr)

    original['mcpServers']['aetherclaude-github']['command'] = '/obsolete/node'
    with open(cfg_path, 'w') as f:
        json.dump(original, f)
    os.makedirs(os.path.join(node_otel, '@splunk', 'otel'))
    open(os.path.join(node_otel, '@splunk', 'otel', 'package.json'), 'w').write('{}')
    p = run(cfg_path, node_otel, '--check')
    check('--check changes nothing', 'would change' in p.stdout and json.load(open(cfg_path)) == original, p.stdout)
    p = run(cfg_path, node_otel)
    cfg = json.load(open(cfg_path))
    gh = cfg['mcpServers']['aetherclaude-github']
    check('uses host Node', gh['command'] == HOST['TOOL_NODE'])
    check('installed: started through the preload', gh['args'] == ['--require', f'{HOST["AC_BIN"]}/mcp-otel-preload.js',
                                                                    f'{HOST["AC_BIN"]}/github-mcp-server.js'], str(gh['args']))
    check('installed: OpenTelemetry env set, other env kept',
          gh['env'].get('OTEL_SERVICE_NAME') == 'aetherclaude-github-mcp' and gh['env'].get('NODE_PATH') == node_otel
          and gh['env'].get('OTEL_EXPORTER_OTLP_PROTOCOL') == 'http/protobuf' and gh['env'].get('KEEP_ME') == '1', str(gh['env']))
    check('other servers untouched', cfg['mcpServers']['codegraph'] == original['mcpServers']['codegraph'])
    check('file mode kept', stat.S_IMODE(os.stat(cfg_path).st_mode) == 0o600, oct(os.stat(cfg_path).st_mode))
    p = run(cfg_path, node_otel)
    check('re-run changes nothing', 'unchanged' in p.stdout, p.stdout)

    os.remove(os.path.join(node_otel, '@splunk', 'otel', 'package.json'))
    run(cfg_path, node_otel)
    gh = json.load(open(cfg_path))['mcpServers']['aetherclaude-github']
    check('uninstalled again: back to a plain start, other env kept',
          gh['args'] == [f'{HOST["AC_BIN"]}/github-mcp-server.js'] and gh.get('env') == {'KEEP_ME': '1'}, str(gh))

    if _FAILED:
        print(f"\n{len(_FAILED)} failure(s): {', '.join(_FAILED)}")
        raise SystemExit(1)
    print('\nall passed')


if __name__ == '__main__':
    main()
