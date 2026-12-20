#!/usr/bin/env bash
# Source for ac-build.service, as acbuild.
#   fetch     update the mirror; write new.tar if main has an unbuilt commit
#   publish   make the finished build the one PRs are compared with
set -euo pipefail
case "$1" in
fetch)
    M=/srv/aetherclaude/checks/main
    export HOME="$M" GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1
    # Only main's current files are needed, not its history.
    [ -d "$M/mirror.git" ] || git init -q --bare "$M/mirror.git"
    git -C "$M/mirror.git" fetch -q --no-tags --depth 1 https://github.com/aethersdr/AetherSDR.git +refs/heads/main:refs/heads/main
    sha=$(git -C "$M/mirror.git" rev-parse refs/heads/main)
    # A commit whose build broke is not tried again until main moves.
    if [ "$sha" = "$(cat "$M/tried" 2>/dev/null)" ]; then rm -f "$M/new.tar"; echo "main $sha was built already"; exit 0; fi
    git -C "$M/mirror.git" archive -o "$M/new.tar.tmp" "$sha"
    echo "$sha" | tee "$M/new.sha" > "$M/tried"
    mv "$M/new.tar.tmp" "$M/new.tar"
    echo "main is now $sha" ;;
publish)
    # Runs in ac-build.service's sandbox.
    sha=$(cat /srv/main/new.sha)
    jq --arg s "$sha" '.source = $s' /srv/out/result.json > /srv/base/result.json.new
    mv /srv/base/result.json.new /srv/base/result.json ;;
esac
