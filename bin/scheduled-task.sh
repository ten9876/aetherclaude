#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/ac-host.sh"
case "${1:-}" in
    contributors) exec "$TOOL_PYTHON" "$AC_BIN/contributor-points.py" collect ;;
    agent-sbom) exec "$AC_BIN/agent-sbom" -o "$AC_LOGS/agent-sbom.cdx.json" --verbose ;;
    cpp-aibom) exec "$AC_BIN/cpp-aibom" scan "$AC_WORKSPACE" -o "$AC_LOGS/aibom-latest.json" --also-cyclonedx "$AC_LOGS/sbom.cdx.json" --verbose ;;
    logrotate) exec "$AC_BIN/rotate-logs.sh" ;;
    eval) exec "$AC_BIN/run-eval.sh" ;;
    vt-scan) exec "$AC_BIN/run-vt-scan.sh" ;;
    batch-triage) exec "$AC_BIN/batch-triage.sh" ;;
    # Detector only: the fuzz step needs the Validator's toolchain.
    antares-sweep) ANTARES_SWEEP_VALIDATE=0 exec "$AC_BIN/antares-sweep.sh" ;;
    *) echo 'Unknown job' >&2; exit 2 ;;
esac
