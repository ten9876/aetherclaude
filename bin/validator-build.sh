# Sourced by the Validator scripts after validator-toolchain.sh.
# validator_build OUT CXX "COMPILE FLAGS" SOURCE... : compile with Ninja and
# ccache in $BUILD, then link with QT_LINK. Sources are named relative to
# $BUILD, where "target" is the checkout, so equal code hits the cache from any
# checkout. Output goes to $BUILD/build.err; returns Ninja's exit code.
command -v ninja >/dev/null && command -v ccache >/dev/null \
    || { echo "The Validator needs ninja and ccache" >&2; return 1; }

ninja_quote() { printf '%s' "$1" | sed 's/[$ :]/$&/g'; }

validator_build() {
    local out="$1" cxx="$2" flags="$3" src objs="" n=0; shift 3
    {
        printf 'rule cxx\n  command = ccache %s %s -MD -MF $out.d -c $in -o $out\n  depfile = $out.d\n  deps = gcc\n' "$cxx" "$flags"
        printf 'rule link\n  command = %s %s $in %s -o $out\n' "$cxx" "$flags" "${QT_LINK[*]}"
        for src in "$@"; do
            n=$((n + 1)); objs="$objs $n.o"
            printf 'build %s: cxx %s\n' "$n.o" "$(ninja_quote "$src")"
        done
        printf 'build %s: link%s\n' "$out" "$objs"
    } > "$BUILD/build.ninja"
    # Ninja refuses to start when MAKEFLAGS names a job slot pool that is gone.
    local pool="${MAKEFLAGS:-}"; pool="${pool##*fifo:}"
    [ -z "${MAKEFLAGS:-}" ] || [ -p "${pool%% *}" ] || local MAKEFLAGS=
    CCACHE_NOHASHDIR=1 ninja -C "$BUILD" "$out" > "$BUILD/build.err" 2>&1
}
