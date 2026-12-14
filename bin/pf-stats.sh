#!/bin/bash
# AetherClaude pf block-stats → dashboard (Ring 1: Firewall).
#
# Two jobs:
#   1. Ring counter — sum the Packets counter across the com.aetherclaude
#      block rules and write it to pf-blocked-count (scan_rings() reads this
#      for the big "packets blocked" number).
#   2. Feed events — parse the blocked packets out of the pflog capture
#      (pf-blocked.log, produced by com.aetherclaude.pflog) and post one BLOCK
#      event per protocol / source / destination, "TCP 192.168.95.105 →
#      104.20.23.154:443 (x3)", with source "pf", which the Firewall ring's
#      event list shows one per row. Posts are signed (X-Ingest-Signature, an
#      HMAC-SHA256 of the body with WEBHOOK_SECRET) as /api/ingest requires;
#      a rejected post is logged to stderr.
#
# Noise control on the feed events (NOT the counter):
#   * multicast / broadcast dsts (mDNS/IGMP/SSDP — 224-239.x, 255.*, IPv6 ff..)
#     are LAN chatter from other hosts, not agent egress → skipped.
#   * within each 15s window the source port is dropped and pairs are counted,
#     so a SYN that retries ~8x is one "(x8)" row; at most MAX_PAIRS rows per
#     window, the rest summed in one "N more" row.
#
# Runs as root (com.aetherclaude.pfstats) from the deploy checkout. The
# dashboard's tail_nftables_log() is a dead stub on macOS; if that is ever
# revived to own this, drop the POST below to avoid duplicate firewall events.
set -uo pipefail

PFLOG=/Users/Shared/aetherclaude/logs/pf-blocked.log
COUNT_FILE=/Users/aetherclaude/logs/pf-blocked-count
INGEST=http://localhost:8080/api/ingest
ENV_FILE=/Users/aetherclaude/.env
MAX_PAIRS=25
TAB=$(printf '\t')

# Read per post, so a rotated secret is picked up without a restart.
ingest_secret() {
    sed -n 's/^WEBHOOK_SECRET=//p' "$ENV_FILE" 2>/dev/null | head -1 | tr -d "\"'"
}

# Only report blocks that happen from now on — seek to the current end of the
# capture so a restart doesn't replay the whole (multi-day) backlog.
OFFSET=$(wc -c < "$PFLOG" 2>/dev/null || echo 0)
OFFSET=${OFFSET// /}

while true; do
    # --- 1. Ring counter: total packets matched by the block rules ---
    blocked=0
    for n in $(sudo pfctl -a com.aetherclaude -vsr 2>/dev/null \
                 | grep -A1 "^block" | grep -o "Packets: [0-9]*" | grep -o "[0-9]*"); do
        blocked=$((blocked + n))
    done
    echo "$blocked" > "$COUNT_FILE"

    # --- 2. Feed events: enrich with real destinations from the pflog ---
    SIZE=$(wc -c < "$PFLOG" 2>/dev/null || echo 0)
    SIZE=${SIZE// /}
    if [ "$SIZE" -lt "$OFFSET" ]; then OFFSET=0; fi   # log rotated / truncated
    if [ "$SIZE" -gt "$OFFSET" ]; then
        PAIRS=$(tail -c +$((OFFSET + 1)) "$PFLOG" 2>/dev/null | awk '
            / > / {
                if ($0 ~ /igmp|ICMP/) next                    # not port traffic
                proto = ($0 ~ /Flags \[/) ? "TCP" : "UDP"
                src = $4; sub(/\.[^.]*$/, "", src)            # drop the source port
                dst = $6; sub(/:$/, "", dst)                  # token after ">"
                port = dst; sub(/.*\./, "", port)             # port = after last "."
                ip = dst;   sub(/\.[^.]*$/, "", ip)           # ip   = before last "."
                if (src == "" || ip == "" || port == "") next
                if (ip ~ /^(22[4-9]|23[0-9])\./) next          # v4 multicast 224-239/4
                if (ip == "255.255.255.255") next              # v4 broadcast
                if (tolower(substr(ip, 1, 2)) == "ff") next    # v6 multicast ff..
                if (ip ~ /:/) ip = "[" ip "]"                  # [v6]:port
                c[proto "\t" src "\t" ip ":" port]++
            }
            END { for (k in c) print c[k] "\t" k }
        ' | sort -t "$TAB" -k1,1rn)
        OFFSET="$SIZE"

        if [ -n "$PAIRS" ]; then
            TS=$(date +%Y-%m-%dT%H:%M:%S)
            # Most frequent first in the list, which shows newest rows on top:
            # so the overflow row goes in first and the top pair last.
            EVENTS=$(printf '%s\n' "$PAIRS" | awk -F '\t' -v ts="$TS" -v max="$MAX_PAIRS" '
                function ev(args) {
                    return "{\"time\":\"" ts "\",\"type\":\"BLOCK\",\"uid\":965,\"binary\":\"pf\",\"args\":\"" args "\",\"policy\":\"pf-firewall\",\"is_agent\":true,\"source\":\"pf\"}"
                }
                NR <= max { row[NR] = ev($2 " " $3 " → " $4 ($1 > 1 ? " (x" $1 ")" : "")) }
                NR > max  { more++ }
                END {
                    out = more ? ev(more " more blocked pairs in this 15 s window") : ""
                    n = (NR < max) ? NR : max
                    for (i = n; i >= 1; i--) out = out (out == "" ? "" : ",") row[i]
                    print out
                }')
            BODY="{\"events\":[$EVENTS]}"
            SIG=$(printf '%s' "$BODY" | /usr/bin/openssl dgst -sha256 -hmac "$(ingest_secret)" | awk '{print $NF}')
            CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$INGEST" \
                -H "Content-Type: application/json" -H "X-Ingest-Signature: $SIG" \
                --data-binary "$BODY")
            [ "$CODE" = 200 ] || echo "$(date '+%Y-%m-%dT%H:%M:%S') pf-stats: ingest refused firewall events (HTTP $CODE)" >&2
        fi
    fi

    sleep 15
done
