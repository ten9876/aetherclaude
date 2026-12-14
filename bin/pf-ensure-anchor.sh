#!/bin/bash
# AetherClaude — keep /etc/pf.conf referencing the com.aetherclaude anchor.
#
# pf evaluates an anchor only while the main ruleset references it, and macOS
# updates can replace /etc/pf.conf with the stock file. This appends the
# anchor and load lines when either is missing and leaves the file alone
# otherwise. The new file must parse (pfctl -n) before it replaces the old one.
#
# Prints "added" when it changed the file and "present" when it didn't; the
# caller reloads pf (pfctl -f /etc/pf.conf) after "added".
#
# Called by scripts/deploy.sh and bin/pf-enable.sh. Runs as root. Idempotent.
# Usage: pf-ensure-anchor.sh [pf.conf path]   (PFCTL overrides /sbin/pfctl)
set -euo pipefail

conf=${1:-/etc/pf.conf}
pfctl=${PFCTL:-/sbin/pfctl}
anchor='anchor "com.aetherclaude"'
load='load anchor "com.aetherclaude" from "/etc/pf.anchors/com.aetherclaude"'

if grep -qxF "$anchor" "$conf" && grep -qxF "$load" "$conf"; then
    echo present
    exit 0
fi

tmp=$(mktemp "${conf}.XXXXXX")
trap 'rm -f "$tmp"' EXIT
grep -vxF -e "$anchor" -e "$load" "$conf" > "$tmp" || true
printf '%s\n%s\n' "$anchor" "$load" >> "$tmp"
"$pfctl" -n -f "$tmp" >/dev/null 2>&1 || {
    echo "pf-ensure-anchor: $tmp does not parse; $conf left unchanged" >&2
    exit 1
}
cp -p "$conf" "$conf.bak-aetherclaude"
cat "$tmp" > "$conf"
echo added
