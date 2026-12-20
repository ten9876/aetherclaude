#!/usr/bin/env bash
# Opens DefenseClaw's terminal dashboard on the Linux host:
#   ssh -t <host> sudo /srv/aetherclaude/repo/bin/operator-tui.sh
# For viewing: it runs as the agent's account with a read-only filesystem and
# cannot signal other processes, so its Setup panel cannot save changes or stop
# the gateway. ac-dc-gateway.service owns the gateway.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run this with sudo" >&2; exit 2; }
[ -t 0 ] && [ -t 1 ] || { echo "Needs a terminal: use ssh -t" >&2; exit 2; }
state=/home/aetherclaude/.connector-state
exec systemd-run --quiet --pty --wait --collect --description="DefenseClaw operator TUI" \
    -p User=aetherclaude -p Group=aetherclaude -p WorkingDirectory=/ \
    -p ProtectSystem=strict -p ProtectHome=read-only -p PrivateTmp=yes -p PrivateDevices=yes \
    -p SystemCallFilter='~kill pidfd_send_signal' -p SystemCallErrorNumber=EPERM -p NoNewPrivileges=yes -p CapabilityBoundingSet= \
    -p ProtectKernelTunables=yes -p ProtectControlGroups=yes -p UMask=0077 \
    -p MemoryMax=2G -p TasksMax=256 -p RuntimeMaxSec=12h \
    -E HOME="$state" -E PATH=/opt/defenseclaw/bin:/usr/bin -E TERM="${TERM:-xterm-256color}" \
    -E NO_PROXY=127.0.0.1,localhost \
    /opt/defenseclaw/bin/defenseclaw tui
