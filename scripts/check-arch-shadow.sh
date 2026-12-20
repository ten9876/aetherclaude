#!/usr/bin/env bash
# Read-only readiness checks. Run as root on the shadow host.
set -euo pipefail
cd /srv/aetherclaude/repo
[[ $EUID == 0 ]]
mountpoint -q /srv/aetherclaude
[[ $(id -u aetherclaude) == 965 && $(id -u ghrunner) == 966 ]]
[[ ! -e /etc/aetherclaude/production-enabled && ! -e /etc/aetherclaude/production-tunnel ]]
[[ $(uname -r) != *lts* ]]
[[ $(od -An -j4 -N1 -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | tr -d ' ') == 1 ]]
echo "Signed boot and host layout OK ($(uname -r))"

for unit in ac-dashboard ac-firewall ac-proc-bridge ac-netlog ac-otelcol ac-dc-gateway \
            tinyproxy ollama tetragon ac-dispatch.socket ac-github-ranges.timer; do
    systemctl is-active --quiet "$unit" || { echo "Inactive $unit"; exit 1; }
done
for timer in config/systemd/ac-*.timer; do
    [[ $timer == */ac-github-ranges.timer || $timer == */ac-codegraph-refresh.timer ]] && continue
    if systemctl is-active --quiet "${timer##*/}"; then echo "Unexpected active timer $timer"; exit 1; fi
done
echo 'Shadow unit states OK'

curl -fsS --max-time 10 http://127.0.0.1:8080/ -o /dev/null
status() {
    curl -sS --max-time 10 -o /dev/null -w '%{http_code}' --data '{}' "http://127.0.0.1:8080/$1"
}
[[ $(status webhook) == 503 && $(status api/ingest) == 401 ]]
curl -fsS --max-time 10 http://127.0.0.1:18970/health |
    jq -e '[.api,.guardrail,.telemetry,.watcher] | all(.state == "running")' >/dev/null
echo 'Shadow intake and gateway subsystems OK'

nft -j list table inet aetherclaude | python3 -I -c '
import json,runpy,sys
check = runpy.run_path("/usr/local/lib/aetherclaude/linux-bridge.py")["verified_count"]
print("Agent drop counter", check(json.load(sys.stdin)))'
runuser -u aetherclaude -- .venv/bin/python -B - <<'PY'
import sqlite3, json, pathlib, time
p = pathlib.Path('/run/ac-netlog/blocked')
assert time.time() - p.stat().st_mtime < 45 and int(p.read_text()) >= 0
settings = json.loads(pathlib.Path('/home/aetherclaude/.claude/settings.json').read_text())
for pattern in ('.env', '.github-app-key.pem', '.connector-state/**'):
    assert f'Read(//home/aetherclaude/{pattern})' in settings['permissions']['deny']
for name in ('events','process'):
    db = sqlite3.connect(f'file:/srv/aetherclaude/data/{name}.db?mode=ro', uri=True)
    assert db.execute('PRAGMA quick_check').fetchall() == [('ok',)], name
    if name == 'events':
        assert not db.execute("SELECT 1 FROM events WHERE source IN ('eslogger','ac_proc') LIMIT 1").fetchone()
    else:
        assert not db.execute("SELECT 1 FROM events WHERE trace_id IS NOT NULL LIMIT 1").fetchone()
        assert {'EXEC','EXIT','FORK','RENAME','UNLINK','SIGNAL'} <= {r[0] for r in db.execute('SELECT DISTINCT type FROM events')}
    db.close()
print('Deny settings, database integrity and process-event separation OK')
PY
