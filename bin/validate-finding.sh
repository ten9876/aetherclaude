#!/usr/bin/env bash
# Foundry Validator (prototype) — turn an Antares Detector finding into ground
# truth by executing the REAL code under AddressSanitizer + UndefinedBehavior-
# Sanitizer against crafted malicious input.
#
#   Detector says:  "src/core/AdifParser.cpp is CWE-787 (out-of-bounds write)"
#   Validator does: build that file + a driver under ASan/UBSan, feed it the
#                   corpus, and report per input:
#                     TRIP      -> a sanitizer fired  (CONFIRMED, with file:line)
#                     CLEAN     -> parsed without a trip (does not reproduce)
#                   plus a control input that MUST stay clean (valid-use check).
#
# This is a prototype wired for the AdifParser finding; the build list
# (--file / --stub) is finding-specific, everything else is reusable. It builds
# locally (the host profile's Qt); the production testbed build belongs in CI/Docker.
#
# Usage:
#   validate-finding.sh --repo <dir> [--cwe CWE-787] [--out verdict.json]
set -uo pipefail

REPO=""; CWE="CWE-787"; OUT=""
FILE="src/core/AdifParser.cpp"          # the Detector-localized file to compile
CONTROL="valid.adi"                     # must parse cleanly (valid use preserved)
# Harness + corpus live in THIS repo (aetherclaude), not the target source, so
# they default relative to this script and are overridable. --repo is only the
# AetherSDR checkout whose $FILE gets compiled under the sanitizers.
# Resolve through the deploy symlink farm (/Users/aetherclaude/bin -> Shared).
_src="${BASH_SOURCE[0]:-$0}"
while [ -L "$_src" ]; do _d="$(cd -P "$(dirname "$_src")" && pwd)"; _src="$(readlink "$_src")"; case "$_src" in /*) ;; *) _src="$_d/$_src";; esac; done
SELF_DIR="$(cd -P "$(dirname "$_src")" && pwd)"
source "$SELF_DIR/ac-host.sh" || exit 2
HARNESS="$SELF_DIR/../tools/validator/adif_validate.cpp"
CORPUS="$SELF_DIR/../tools/validator/corpus"
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="$2"; shift 2;;
    --cwe) CWE="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --file) FILE="$2"; shift 2;;
    --harness) HARNESS="$2"; shift 2;;
    --corpus) CORPUS="$2"; shift 2;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[ -n "$OUT" ] && rm -f "$OUT"   # never leave an earlier run's verdict
[ -n "$REPO" ] || { echo "need --repo <AetherSDR checkout>" >&2; exit 2; }
[ -d "$REPO/src" ] || { echo "no src/ under $REPO" >&2; exit 2; }
[ -f "$HARNESS" ] || { echo "missing harness $HARNESS" >&2; exit 2; }
[ -d "$CORPUS" ] || { echo "missing corpus dir $CORPUS" >&2; exit 2; }

source "$SELF_DIR/validator-toolchain.sh" || { echo "Qt moc or LLVM clang++ not found" >&2; exit 3; }
source "$SELF_DIR/validator-build.sh" || exit 3
CXX="${CXX:-$LLVM_CXX}"

BUILD="$(mktemp -d -t validator.XXXXXX)" || exit 3
trap 'rm -rf "$BUILD"' EXIT

# One-symbol stub for the null-guarded DXCC branch so we link JUST AdifParser
# (CtyDatParser is a plain class; the method is never called at runtime).
cat > "$BUILD/stubs.cpp" <<'CPP'
#include "core/CtyDatParser.h"
namespace AetherSDR {
QString CtyDatParser::resolvePrimaryPrefix(const QString&) const { return {}; }
}
CPP

# AdifParser has Q_OBJECT -> moc the header for its meta-object symbols.
ln -s "$(cd "$REPO" && pwd)" "$BUILD/target"
(cd "$BUILD" && "$MOC" -Itarget/src target/src/core/AdifParser.h -o moc_AdifParser.cpp) 2>"$BUILD/moc.err" \
  || { echo "moc failed:"; cat "$BUILD/moc.err"; exit 3; }

SAN="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"
BIN="$BUILD/validate_bin"

echo "== building $FILE + driver under ASan+UBSan =="
if ! validator_build "$(basename "$BIN")" "$CXX" "-std=c++20 -g $SAN -Itarget/src ${QT_INC[*]}" \
      "target/$FILE" moc_AdifParser.cpp stubs.cpp "$(realpath "$HARNESS")"; then
  echo "BUILD FAILED:"; tail -30 "$BUILD/build.err"; exit 3
fi
echo "  built: $BIN"

export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:exitcode=99"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1:exitcode=99"

FILEBASE="$(basename "$FILE")"
confirmed=0; control_ok="unknown"; results=""
echo "== running corpus against the real parser =="
for f in "$CORPUS"/*.adi; do
  name="$(basename "$f")"
  log="$BUILD/run-$name.log"
  "$BIN" "$f" >"$log" 2>&1; code=$?
  trip=""
  if grep -qE "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|SUMMARY: (Address|Undefined)" "$log"; then
    trip="$(grep -hE "runtime error:|SUMMARY:|ERROR: AddressSanitizer" "$log" | head -1 | sed 's/^[[:space:]]*//')"
    hit_here=$(grep -c "$FILEBASE" "$log" 2>/dev/null || echo 0)
  else
    hit_here=0
  fi
  if [ -n "$trip" ]; then
    verdict="TRIP"; [ "$name" != "$CONTROL" ] && confirmed=1
    [ "$name" = "$CONTROL" ] && control_ok="no"
    printf '  [TRIP ] %-18s exit=%s  %s\n' "$name" "$code" "$trip"
  elif [ "$code" -ne 0 ]; then
    echo "NO VERDICT: $name exited $code without a sanitizer report" >&2
    tail -5 "$log" >&2
    exit 3
  else
    verdict="CLEAN"
    [ "$name" = "$CONTROL" ] && control_ok="yes"
    printf '  [clean] %-18s exit=%s  %s\n' "$name" "$code" "$(grep -h harness "$log" | head -1)"
  fi
  results="${results}${results:+,}{\"input\":\"$name\",\"verdict\":\"$verdict\",\"exit\":$code,\"in_localized_file\":$([ "${hit_here:-0}" -gt 0 ] && echo true || echo false),\"detail\":\"$(printf '%s' "${trip:-}" | sed 's/"/\\"/g' | cut -c1-200)\"}"
done

if [ "$confirmed" -eq 1 ]; then
  overall="CONFIRMED"
else
  overall="UNCONFIRMED"
fi
echo ""
echo "== VERDICT: $overall  ($CWE @ $FILE) · valid-use control: $control_ok =="

payload="{\"file\":\"$FILE\",\"cwe\":\"$CWE\",\"verdict\":\"$overall\",\"control_clean\":\"$control_ok\",\"results\":[$results]}"
[ -n "$OUT" ] && printf '%s\n' "$payload" > "$OUT"
printf '%s\n' "$payload"
[ "$overall" = "CONFIRMED" ] && exit 1 || exit 0
