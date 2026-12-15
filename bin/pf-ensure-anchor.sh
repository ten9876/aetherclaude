#!/bin/bash
# AetherClaude — keep /etc/pf.conf referencing the com.aetherclaude anchor,
# with the options that anchor needs.
#
# pf evaluates an anchor only while the main ruleset references it, and macOS
# updates can replace /etc/pf.conf with the stock file. This keeps:
#   * `set skip on lo0` and `set limit states 100000` ahead of the first rule
#     (pf.conf takes options before rules). The anchor keeps state for the
#     dashboard's inbound connections and for every reply the agent user's
#     listeners send; at pf's default of 10,000 states the table fills when
#     the host is busy and new connections, local ones included, are dropped.
#     Loopback needs no filtering: the anchor passes all of it.
#   * the anchor and load lines at the end.
# It leaves the file alone when all four lines are present. The new file must
# parse (pfctl -n) before it replaces the old one.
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
skip='set skip on lo0'
limit='set limit states 100000'

if grep -qxF "$anchor" "$conf" && grep -qxF "$load" "$conf" \
        && grep -qxF "$skip" "$conf" && grep -qxF "$limit" "$conf"; then
    echo present
    exit 0
fi

tmp=$(mktemp "${conf}.XXXXXX")
trap 'rm -f "$tmp"' EXIT
{ grep -vxF -e "$anchor" -e "$load" -e "$skip" -e "$limit" "$conf" || true; } \
    | awk -v skip="$skip" -v limit="$limit" '
        !done && $0 !~ /^[[:space:]]*(#|$)/ { print skip; print limit; done = 1 }
        { print }
        END { if (!done) { print skip; print limit } }' > "$tmp"
printf '%s\n%s\n' "$anchor" "$load" >> "$tmp"
"$pfctl" -n -f "$tmp" >/dev/null 2>&1 || {
    echo "pf-ensure-anchor: $tmp does not parse; $conf left unchanged" >&2
    exit 1
}
cp -p "$conf" "$conf.bak-aetherclaude"
cat "$tmp" > "$conf"
echo added
