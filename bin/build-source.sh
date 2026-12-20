#!/usr/bin/env bash
# Source for ac-build.service, as acbuild.
#   fetch     update the mirror; write new.tar if main has an unbuilt commit
#   publish   make the finished build the one PRs are compared with
set -euo pipefail
# Results are comparable only between builds made with the same script.
recipe() { sha256sum < "$(dirname "$0")/debug-build.sh" | cut -d' ' -f1; }
case "$1" in
fetch)
    M=/srv/aetherclaude/checks/main
    # These files describe the build that is running; leave them alone until it ends.
    if [ "$(systemctl show ac-build.service -p ActiveState --value)" = activating ]; then echo "a build is running"; exit 0; fi
    export HOME="$M" GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1
    # Only main's current files are needed, not its history.
    [ -d "$M/mirror.git" ] || git init -q --bare "$M/mirror.git"
    git -C "$M/mirror.git" fetch -q --no-tags --depth 1 https://github.com/aethersdr/AetherSDR.git +refs/heads/main:refs/heads/main
    sha=$(git -C "$M/mirror.git" rev-parse refs/heads/main)
    recipe=$(recipe)
    # A commit whose build broke is not tried again until main or the recipe changes.
    if [ "$sha $recipe" = "$(cat "$M/tried" 2>/dev/null)" ]; then rm -f "$M/new.tar"; echo "main $sha was built already"; exit 0; fi
    git -C "$M/mirror.git" archive -o "$M/new.tar.tmp" "$sha"
    echo "$sha" > "$M/new.sha"
    echo "$recipe" > "$M/new.recipe"
    echo "$sha $recipe" > "$M/tried"
    mv "$M/new.tar.tmp" "$M/new.tar"
    echo "main is now $sha" ;;
publish)
    # Runs in ac-build.service's sandbox.
    sha=$(cat /srv/main/new.sha)
    # Some tests fail on main only now and then. Every failure of the last ten
    # builds counts as main's own.
    [ -s /srv/base/result.json ] || echo '{}' > /srv/base/result.json
    jq --arg s "$sha" --arg r "$(cat /srv/main/new.recipe)" --slurpfile old /srv/base/result.json '
        .source = $s | .recipe = $r
        | .history = ([.failing] + ($old[0].history // [$old[0].failing // []]))[:10]
        | .failing = (.history | add | unique)' /srv/out/result.json > /srv/base/result.json.new
    mv /srv/base/result.json.new /srv/base/result.json ;;
esac
