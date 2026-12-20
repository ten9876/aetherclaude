#!/usr/bin/env bash
# Weekly rotation of DEFENSECLAW_GATEWAY_TOKEN (and the dashboard webhook
# bearer that DefenseClaw uses to authenticate to /defenseclaw-webhook).
#
# Why we don't use `defenseclaw setup rotate-token`: that command lives
# in the Python CLI which hasn't been published with 0.3.x release
# artifacts yet. So we do the equivalent manually: replace the token
# value in ~/.defenseclaw/.env (atomic 0o600 write) and restart the
# gateway sidecar, which is what the official command would do.
#
# Triggered by /Library/LaunchDaemons/com.aetherclaude.dc-rotate.plist
# weekly (Sunday 04:00). Manual invocation:
#   sudo -u aetherclaude /Users/Shared/aetherclaude/bin/run-defenseclaw-rotate.sh

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/ac-host.sh"
export PATH="$AC_BIN:$AC_HOME/.local/bin:${TOOL_BASH%/*}:/usr/bin:/bin"
export HOME="$AC_HOME"
umask 077
if [[ ${1:-} == --dry-run ]]; then
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    mkdir "$tmpdir/.defenseclaw"
    printf 'PRESERVE=1\nDEFENSECLAW_DASHBOARD_BEARER=old\n' > "$tmpdir/.env"
    cp "$tmpdir/.env" "$tmpdir/.defenseclaw/.env"
    HOME=$tmpdir
elif [[ $# != 0 ]]; then
    exit 2
elif [[ $OSTYPE == linux* && ${INVOCATION_ID:-} == "" ]]; then
    echo 'Use ac-dc-rotate.service to refresh both services' >&2
    exit 2
fi
ENV_FILE="$HOME/.defenseclaw/.env"
DASH_ENV_FILE="$HOME/.env"
LOG="$AC_LOGS/orchestrator.log"
if [[ ${1:-} == --dry-run ]]; then LOG=$tmpdir/test.log; fi
for f in "$ENV_FILE" "$DASH_ENV_FILE"; do
    [[ -f $f && -r $f && ! -L $f && -w ${f%/*} ]] || { echo "Cannot safely rotate $f" >&2; exit 1; }
done

mkdir -p "$(dirname "$LOG")"
ts() { date "+%Y-%m-%dT%H:%M:%S"; }
log() { echo "$(ts) $1" >> "$LOG"; }

# 1. Generate new tokens
NEW_GATEWAY_TOKEN=$(openssl rand -hex 32)
NEW_DASH_BEARER=$(openssl rand -hex 16)

# 2. Update DefenseClaw's .env (gateway token + matching webhook bearer)
stage_file() (
    local path=$1 tmp
    tmp=$(mktemp "${path}.new.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    awk '!/^DEFENSECLAW_DASHBOARD_BEARER=/ && !(gateway && /^DEFENSECLAW_GATEWAY_TOKEN=/)' \
        gateway="$2" "$path" > "$tmp"
    if [[ $2 == 1 ]]; then printf 'DEFENSECLAW_GATEWAY_TOKEN=%s\n' "$NEW_GATEWAY_TOKEN" >> "$tmp"; fi
    printf 'DEFENSECLAW_DASHBOARD_BEARER=%s\n' "$NEW_DASH_BEARER" >> "$tmp"
    mv "$tmp" "$path"
)
stage_file "$ENV_FILE" 1
stage_file "$DASH_ENV_FILE" 0
if [[ ${1:-} == --dry-run ]]; then
    for f in "$ENV_FILE" "$DASH_ENV_FILE"; do
        grep -qx PRESERVE=1 "$f"
        [[ $(grep '^DEFENSECLAW_DASHBOARD_BEARER=' "$f") == "DEFENSECLAW_DASHBOARD_BEARER=$NEW_DASH_BEARER" ]]
    done
    grep -qE '^DEFENSECLAW_GATEWAY_TOKEN=[0-9a-f]{64}$' "$ENV_FILE"
    echo 'Synthetic rotation passed. Live files and services unchanged.'
    exit 0
fi
if [[ $OSTYPE == linux* ]]; then
    # systemd runs the two fixed restarts as ExecStartPost.
    log "Token Rotated: gateway and dashboard credentials updated"
    exit 0
fi

# 4. Restart gateway via launchd so the new token takes effect.
# launchd runs the gateway in the foreground under com.aetherclaude.dc-gateway
# (KeepAlive); kickstart -k restarts it through launchd. Without a sudoers
# entry for that, stop the foreground gateway process (this user owns it) and
# KeepAlive respawns it, reading the new token from .env at startup. The match
# is the bare binary path, so `defenseclaw-gateway tui` sessions are left alone.
if ! /usr/bin/sudo -n /bin/launchctl kickstart -k system/com.aetherclaude.dc-gateway >/dev/null 2>&1; then
    /usr/bin/pkill -TERM -u "$(id -u)" -f '^/Users/aetherclaude/.local/bin/defenseclaw-gateway$' || true
    log "Token rotation: dc-gateway kickstart not permitted; stopped gateway for launchd restart"
fi
sleep 3

# 5. Reload dashboard so the new bearer is read from .env at startup.
# `launchctl kickstart -k system/...` requires root; a tight sudoers entry
# at /etc/sudoers.d/aetherclaude-dc-rotate grants the dashboard kickstart
# (and, where present, the dc-gateway one used in step 4).
/usr/bin/sudo -n /bin/launchctl kickstart -k system/com.aetherclaude.dashboard >/dev/null 2>&1 || true

# 6. Log a single line the dashboard tailer will catch
TOKEN_PREFIX="${NEW_GATEWAY_TOKEN:0:8}"
log "Token Rotated: gateway prefix=${TOKEN_PREFIX}…"
