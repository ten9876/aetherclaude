#!/opt/homebrew/bin/bash
# AetherClaude deploy script — run on the Mac Mini as the jeremy user (with sudo)
#
# Pulls the latest changes, syncs scripts into /Users/aetherclaude/bin via symlinks,
# and restarts affected launchd services.
#
# Usage: ./scripts/deploy.sh [--no-restart]

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_TARGET="/Users/aetherclaude/bin"
SKILLS_TARGET="/Users/aetherclaude/skills"
AGENTS_TARGET="/Users/aetherclaude/.claude/agents"
RESTART=true

for arg in "$@"; do
    case "$arg" in
        --no-restart) RESTART=false ;;
    esac
done

echo "==> Pulling latest from origin/main"
git -C "$REPO_DIR" pull --ff-only

echo "==> Syncing scripts into $BIN_TARGET (via symlinks)"
for f in "$REPO_DIR"/bin/*; do
    name=$(basename "$f")
    target="$BIN_TARGET/$name"
    current=$(readlink "$target" 2>/dev/null || true)
    if [ "$current" != "$f" ]; then
        sudo -u aetherclaude ln -sfn "$f" "$target"
        echo "   linked $name"
    fi
done

echo "==> Syncing skills into $SKILLS_TARGET (via symlinks)"
for f in "$REPO_DIR"/skills/*.md; do
    name=$(basename "$f")
    target="$SKILLS_TARGET/$name"
    current=$(readlink "$target" 2>/dev/null || true)
    if [ "$current" != "$f" ]; then
        sudo -u aetherclaude ln -sfn "$f" "$target"
        echo "   linked $name"
    fi
done

echo "==> Syncing Claude subagents into $AGENTS_TARGET (via symlinks)"
sudo -u aetherclaude mkdir -p "$AGENTS_TARGET"
for f in "$REPO_DIR"/config/claude/agents/*.md; do
    name=$(basename "$f")
    target="$AGENTS_TARGET/$name"
    current=$(readlink "$target" 2>/dev/null || true)
    if [ "$current" != "$f" ]; then
        sudo -u aetherclaude ln -sfn "$f" "$target"
        echo "   linked $name"
    fi
done

echo "==> Syncing Claude tool deny list into the agent's settings.json"
# Merges permissions.deny only; every other key in settings.json is
# hand-managed and left alone. Idempotent, so this is a no-op on most
# deploys. Never fatal: a broken deny sync must not block shipping code,
# and run-agent.sh still passes --disallowedTools independently.
sudo "$REPO_DIR/bin/sync-claude-settings.py" \
    --settings /Users/aetherclaude/.claude/settings.json \
    --deny-list "$REPO_DIR/config/claude/deny-tools.json" \
    | sed 's/^/   /' || echo "   WARNING: deny-list sync failed (continuing)"

echo "==> Syncing pf anchor"
if ! sudo diff -q "$REPO_DIR/config/pf/com.aetherclaude" /etc/pf.anchors/com.aetherclaude >/dev/null 2>&1; then
    sudo cp "$REPO_DIR/config/pf/com.aetherclaude" /etc/pf.anchors/com.aetherclaude
    sudo pfctl -a com.aetherclaude -f /etc/pf.anchors/com.aetherclaude 2>&1 | grep -v "could result\|No ALTQ\|ALTQ related" || true
    echo "   pf reloaded"
fi
# The anchor is enforced only while /etc/pf.conf references it.
pf_ref=$(sudo /bin/bash "$REPO_DIR/bin/pf-ensure-anchor.sh" 2>&1) || pf_ref="error: $pf_ref"
case "$pf_ref" in
    present) ;;
    added)
        sudo pfctl -f /etc/pf.conf 2>&1 | grep -v "could result\|No ALTQ\|ALTQ related" || true
        echo "   pf.conf now references the anchor; pf reloaded" ;;
    *) echo "   WARNING: pf.conf anchor check failed: $pf_ref" ;;
esac

echo "==> Syncing cloudflared config"
if ! sudo diff -q "$REPO_DIR/config/cloudflared/config.yml" /Users/aetherclaude/.cloudflared/config.yml >/dev/null 2>&1; then
    sudo cp "$REPO_DIR/config/cloudflared/config.yml" /Users/aetherclaude/.cloudflared/config.yml
    sudo chown aetherclaude:staff /Users/aetherclaude/.cloudflared/config.yml
    [ "$RESTART" = true ] && sudo launchctl kickstart -k system/com.aetherclaude.cloudflared
fi

echo "==> Syncing tinyproxy config + allowlist"
tinyproxy_changed=false
if ! sudo diff -q "$REPO_DIR/config/tinyproxy/tinyproxy.conf" /opt/homebrew/etc/tinyproxy/tinyproxy.conf >/dev/null 2>&1; then
    sudo cp "$REPO_DIR/config/tinyproxy/tinyproxy.conf" /opt/homebrew/etc/tinyproxy/tinyproxy.conf
    tinyproxy_changed=true
fi
if ! sudo diff -q "$REPO_DIR/config/tinyproxy/allowlist" /opt/homebrew/etc/tinyproxy/allowlist >/dev/null 2>&1; then
    sudo cp "$REPO_DIR/config/tinyproxy/allowlist" /opt/homebrew/etc/tinyproxy/allowlist
    tinyproxy_changed=true
fi
if [ "$tinyproxy_changed" = true ] && [ "$RESTART" = true ]; then
    sudo launchctl kickstart -k system/com.aetherclaude.tinyproxy
    echo "   tinyproxy reloaded"
fi

echo "==> Syncing launchd plists"
for f in "$REPO_DIR"/config/launchd/*.plist; do
    name=$(basename "$f")
    target="/Library/LaunchDaemons/$name"
    if ! sudo diff -q "$f" "$target" >/dev/null 2>&1; then
        sudo cp "$f" "$target"
        sudo chown root:wheel "$target"
        sudo chmod 644 "$target"
        if [ "$RESTART" = true ]; then
            label="${name%.plist}"
            sudo launchctl bootout "system/$label" 2>/dev/null || true
            # bootout returns before launchd finishes tearing the job
            # down; an immediate bootstrap of the same label races the
            # teardown and fails with "Bootstrap failed: 5: Input/output
            # error" — which under set -e killed the whole deploy and
            # left the service unloaded (2026-07-22 tunnel outage).
            # Wait for the label to disappear, then retry bootstrap.
            for _ in $(seq 1 20); do
                sudo launchctl print "system/$label" >/dev/null 2>&1 || break
                sleep 0.5
            done
            bootstrapped=false
            for _ in $(seq 1 5); do
                if sudo launchctl bootstrap system "$target"; then
                    bootstrapped=true
                    break
                fi
                sleep 2
            done
            if [ "$bootstrapped" != true ]; then
                echo "ERROR: bootstrap failed for $label after 5 attempts" >&2
                exit 1
            fi
            echo "   reloaded $label"
        fi
    fi
done

echo "==> Codegraph extractor image"
# The codegraph refresh runs aetherclaude-codegraph:latest; rebuild it when its
# Dockerfile or entrypoint changes. Docker runs under colima as jeremy. Never
# fatal: on a failed build the refresh keeps running the previous image.
CG_DIR="$REPO_DIR/docker/codegraph"
CG_STAMP=/Users/Shared/aetherclaude/cache/codegraph-image.sha256
cg_sum=$(cat "$CG_DIR/Dockerfile" "$CG_DIR/codegraph-run.sh" | shasum -a 256 | cut -d' ' -f1)
if [ "$(cat "$CG_STAMP" 2>/dev/null || true)" != "$cg_sum" ]; then
    if sudo -u jeremy -H env DOCKER_HOST=unix:///Users/jeremy/.colima/default/docker.sock \
           /opt/homebrew/opt/docker/bin/docker build -q \
           -t aetherclaude-codegraph:latest "$CG_DIR" >/dev/null 2>&1; then
        echo "$cg_sum" | sudo -u jeremy tee "$CG_STAMP" >/dev/null
        echo "   rebuilt aetherclaude-codegraph:latest"
    else
        echo "   WARNING: codegraph image build failed (the refresh keeps the previous image)"
    fi
fi

echo "==> OpenTelemetry Collector config"
# The collector reads config/otelcol/config.yaml only at start: restart it when
# the file changes. Skipped where the collector isn't installed (its binary and
# account are a one-time manual install).
OC_CFG="$REPO_DIR/config/otelcol/config.yaml"
OC_STAMP=/Users/Shared/aetherclaude/cache/otelcol-config.sha256
if [ -x /usr/local/lib/aetherclaude-otel/otelcol ] && [ -f "$OC_CFG" ]; then
    oc_sum=$(shasum -a 256 "$OC_CFG" | cut -d' ' -f1)
    if [ "$(cat "$OC_STAMP" 2>/dev/null || true)" != "$oc_sum" ]; then
        if sudo launchctl kickstart -k system/com.aetherclaude.otelcol 2>/dev/null; then
            echo "$oc_sum" | sudo -u jeremy tee "$OC_STAMP" >/dev/null
            echo "   restarted the collector for the new config"
        else
            echo "   WARNING: collector restart failed (it keeps the previous config)"
        fi
    fi
fi

echo "==> OpenTelemetry for the GitHub MCP server"
# Splunk's OpenTelemetry distribution for Node, pinned by config/node-otel's
# lockfile, installed outside the repo when the lockfile changes. No package
# install scripts run (--ignore-scripts); the profiler they would build stays
# off. mcp-config-otel.py then points the MCP server at bin/mcp-otel-preload.js,
# or back to a plain start if the install is missing. Never fatal.
NO_SRC="$REPO_DIR/config/node-otel"
NO_DIR=/Users/Shared/aetherclaude/node-otel
NO_STAMP=/Users/Shared/aetherclaude/cache/node-otel.sha256
no_sum=$(cat "$NO_SRC/package.json" "$NO_SRC/package-lock.json" | shasum -a 256 | cut -d' ' -f1)
if [ "$(cat "$NO_STAMP" 2>/dev/null || true)" != "$no_sum" ]; then
    if sudo mkdir -p "$NO_DIR" \
       && sudo cp "$NO_SRC/package.json" "$NO_SRC/package-lock.json" "$NO_DIR/" \
       && sudo /bin/sh -c "cd '$NO_DIR' && /opt/homebrew/bin/npm ci --ignore-scripts --omit=dev --no-audit --no-fund --loglevel=error --cache /Users/Shared/aetherclaude/cache/npm-cache" >/dev/null; then
        sudo chmod -R a+rX "$NO_DIR"
        echo "$no_sum" | sudo -u jeremy tee "$NO_STAMP" >/dev/null
        echo "   installed $(sudo /opt/homebrew/bin/node -p "require('$NO_DIR/node_modules/@splunk/otel/package.json').version" 2>/dev/null | sed 's/^/@splunk\/otel /')"
    else
        echo "   WARNING: node-otel install failed (the MCP server runs untraced)"
    fi
fi
sudo "$REPO_DIR/bin/mcp-config-otel.py" 2>&1 | sed "s/^/   /" || true

echo "==> Asserting power-failure auto-recovery settings"
# Server power posture, asserted every deploy (idempotent) so an OS update
# or manual System Settings change can't silently strip it:
#   autorestart 1  — power comes back => Mac boots itself
#   sleep 0        — never system-sleep (headless server; services must poll)
#   disksleep 0    — keep storage awake with it
#   womp 1         — wake on network access, belt-and-suspenders
# restartfreeze: reboot after a kernel freeze instead of hanging at a
# dead prompt until someone drives to the machine.
# FileVault is disabled, so a power-loss boot reaches the login window
# unattended and every system LaunchDaemon (runner, cloudflared,
# dashboard, tinyproxy, ollama, watchdog) starts without a human.
sudo pmset -a autorestart 1 sleep 0 disksleep 0 womp 1 2>/dev/null || true
sudo systemsetup -setrestartfreeze on >/dev/null 2>&1 || true

if [ "$RESTART" = true ]; then
    echo "==> Kicking dashboard to pick up script changes"
    sudo launchctl kickstart -k system/com.aetherclaude.dashboard 2>/dev/null || true

    # Ensure Galileo's live scorers are enabled on the agent-runs log stream.
    # Idempotent + fail-open — server-side config that persists, but re-asserting
    # it here means a fresh box (or a recreated log stream) is self-healing.
    # Runs as the sandboxed user through tinyproxy, like the dashboard forward.
    echo "==> Ensuring Galileo live scorers are enabled (best-effort)"
    sudo -u aetherclaude env HOME=/Users/aetherclaude \
        HTTPS_PROXY=http://127.0.0.1:8888 HTTP_PROXY=http://127.0.0.1:8888 NO_PROXY=127.0.0.1,localhost \
        bash -c 'set -a; [ -f /Users/aetherclaude/.env ] && . /Users/aetherclaude/.env; set +a; \
            /Users/Shared/aetherclaude/.venv/bin/python3 /Users/aetherclaude/bin/galileo-enable-scorers.py' \
        2>&1 | sed "s/^/   /" || true
    # NOTE: Do NOT kickstart com.aetherclaude.agent here. That plist
    # runs the same /Users/aetherclaude/bin/run-agent.sh that the
    # dashboard's /webhook handler also spawns directly via
    # subprocess.Popen for every incoming GitHub event. `launchctl
    # kickstart -k` on macOS SIGTERMs every process matching the
    # plist's ProgramArguments — including the dashboard-spawned
    # in-flight orchestrators that are mid-PR-creation. Trace
    # 5a19c310 (#2486) died exactly this way: commit-signed.js had
    # just pushed the branch, the orch was 2 lines away from
    # creating the PR, deploy ran, SIGTERM landed, branch left
    # orphaned without a PR. The agent plist itself is a no-op
    # service (no calendar/interval trigger, exits on missing argv);
    # picking up script changes happens automatically on next webhook
    # because each invocation execs the script fresh from the symlink.
fi

echo "==> Done"
