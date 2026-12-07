#!/usr/bin/env bash
set -eu

MYDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
TESTDIR="$MYDIR/tests"
# Profile, as with ./build.sh: `./compiletest_rust.sh [release|debug] [...]` or
# PROFILE=release; default debug. An explicit SIC=/path/to/sic wins. SIC is
# exported so nested runs (CPP_MODE=both) test the same binary.
PROFILE="${PROFILE:-debug}"
case "${1:-}" in release|debug) PROFILE="$1"; shift ;; esac
case "$PROFILE" in release|debug) ;; *) echo "unknown profile '$PROFILE' (release, debug)"; exit 2 ;; esac
SIC="${SIC:-$MYDIR/siccomp/target/$PROFILE/sic}"
if [ ! -x "$SIC" ]; then echo "no compiler at $SIC — build it: ./build.sh $PROFILE"; exit 2; fi
export SIC
# Say which compiler is under test (a stale debug build passed for current is easy to miss).
echo "compiler: $SIC ($PROFILE, built $(date -r "$SIC" '+%Y-%m-%d %H:%M'), $("$SIC" --version 2>/dev/null | head -1 || echo 'version unknown'))"
# sic/franken: the stages running in SIC (a compiler without -print-parts has none).
if parts_table="$("$SIC" -print-parts 2>/dev/null)"; then
    echo "SIC parts: $(awk 'NR > 1 && $4 == "yes" { printf "%s%s", s, $1; s = "," }' <<< "$parts_table" | grep . || echo none)"
fi
CC="${CC:-cc}"
CFLAGS=${CFLAGS:-}
# FAILFAST=1: stop at the first failing test and exit non-zero immediately (used by
# check.sh). Either way, the script exits non-zero at the end if any test failed.
FAILFAST="${FAILFAST:-}"
# JOBS=N: run N tests at once (default 1). Output stays in test order.
JOBS="${JOBS:-1}"

# Guard against testing a stale compiler: warn when any compiler source is
# newer than the binary under test (e.g. only the release build was rebuilt).
if [ -x "$SIC" ] && [ -d "$MYDIR/siccomp/crates" ]; then
    newer="$(find "$MYDIR/siccomp/crates" -name '*.rs' -newer "$SIC" -print -quit 2>/dev/null)"
    [ -n "$newer" ] && echo "WARNING: $SIC is older than $newer — rebuild it (cargo build / ./build.sh)" >&2
fi
# LINK_MODE selects what links the test programs:
#   sic     sic itself, as the driver (default) — the built-in wild linker, or
#           whatever $SIC_LD names
#   cc      the system C driver ($CC), the way it used to be
#   both    run the whole suite once with each, and fail if either fails
case "${LINK_MODE:-sic}" in
    sic) LINKER="$SIC" ;;
    cc)  LINKER="$CC" ;;
    both)
        both_rc=0
        for m in sic cc; do
            echo "=== LINK_MODE=$m"
            LINK_MODE=$m "$0" "$@" || both_rc=1
        done
        exit $both_rc
        ;;
    *) echo "unknown LINK_MODE '${LINK_MODE}' (sic, cc, both)"; exit 2 ;;
esac
if [ "$LINKER" = "$SIC" ]; then
    echo "linker: sic ($("$SIC" -print-prog-name=ld 2>/dev/null || echo unknown))"
else
    echo "linker: $LINKER"
fi

# CPP_MODE selects the preprocessor sic runs:
#   global  the system `cpp`
#   sic     this repository's sic-cpp (sic-cpp/sic-cpp; must be built)
#   both    run the whole suite once with each, and fail if either fails
#   unset   sic's own choice: $SIC_CPP, else sic-cpp on PATH, else the repo's
#           sic-cpp, else `cpp` (see `sic -print-prog-name=cpp`)
case "${CPP_MODE:-}" in
    global) export SIC_CPP="cpp" ;;
    sic)
        export SIC_CPP="$MYDIR/sic-cpp/sic-cpp"
        [ -x "$SIC_CPP" ] || { echo "CPP_MODE=sic: $SIC_CPP is not built (make -C sic-cpp)"; exit 2; }
        ;;
    both)
        both_rc=0
        for m in global sic; do
            echo "=== CPP_MODE=$m"
            CPP_MODE=$m "$0" "$@" || both_rc=1
        done
        exit $both_rc
        ;;
    "") ;;
    *) echo "unknown CPP_MODE '${CPP_MODE}' (global, sic, both)"; exit 2 ;;
esac
# (A sic older than -print-prog-name reports nothing useful; say so.)
pp_name="$("$SIC" -print-prog-name=cpp 2>/dev/null)" || pp_name=""
echo "preprocessor: ${pp_name:-unknown ($SIC predates -print-prog-name; rebuild it)}"

outfolder="${1:-/tmp/sic_rust_tests}"
mkdir -p "$outfolder"

# The back end the tests compile with: $SIC_BACKEND, else sic's default.
BACKEND="${SIC_BACKEND:-$("$SIC" -print-backends 2>/dev/null | head -1)}"

tests=0; success=0; failed_list=()

dotest() {
    local test="$1"
    # Keeps the extension: a `.c` and a `.sic` test may share a name.
    local base; base=$(basename "$test")

    local flags=""
    [ -f "$test.flags" ] && flags=$(cat "$test.flags")
    # `.env`: VAR=value words set for the compile (a build system's `LD=ld`).
    local envs=""
    [ -f "$test.env" ] && envs=$(cat "$test.env")

    # `.cranelift-only`: what only the Cranelift back end does (a limitation of
    # its out-of-line inline assembly): the first line says what.
    if [ "$BACKEND" != cranelift ] && [ -f "$test.cranelift-only" ]; then
        echo "PASS $base (Cranelift only)"
        return 0
    fi
    # `.llvm-only`: what only the LLVM back end does (`long double` in x87
    # precision): the first line says what.
    if [ "$BACKEND" != llvm ] && [ -f "$test.llvm-only" ]; then
        echo "PASS $base (LLVM only)"
        return 0
    fi
    # `.skip-llvm`: optimized code from LLVM differs where C allows it; the first
    # line says how.
    if [ "$BACKEND" = llvm ] && [ -f "$test.skip-llvm" ] && [[ " ${CFLAGS:-} " != *" -O0 "* ]]; then
        echo "PASS $base (skipped on LLVM)"
        return 0
    fi

    local bin_file="$outfolder/$base.bin"
    local obj_file="$outfolder/$base.o"

    # `.xfail` marker: the test passes iff sic *rejects* the source (used to pin
    # sic-only syntax, e.g. a `.sic` file that must fail because it uses a
    # reserved Rust-style type alias as an identifier). A non-empty marker's
    # first line is the expected diagnostic: it must appear in sic's output.
    if [ -f "$test.xfail" ]; then
        if env $envs "$SIC" -c "$test" -o "$obj_file" $flags ${CFLAGS} 2>"$outfolder/$base.err"; then
            echo "FAIL $base: expected compile failure but it compiled"
            return 1
        fi
        local want
        want="$(head -n 1 "$test.xfail")"
        if [ -n "$want" ] && ! grep -qF -- "$want" "$outfolder/$base.err"; then
            echo "FAIL $base: expected the diagnostic: $want"
            head -n 3 "$outfolder/$base.err"
            return 1
        fi
        echo "PASS $base (expected compile failure)"
        return 0
    fi

    if ! env $envs "$SIC" -c "$test" -o "$obj_file" $flags ${CFLAGS} 2>"$outfolder/$base.err"; then
        echo "FAIL $base: compile error"
        cat "$outfolder/$base.err"
        return 1
    fi
    if ! $LINKER "$obj_file" -o "$bin_file" -lm $flags 2>"$outfolder/$base.link.err"; then
        echo "FAIL $base: link error"
        cat "$outfolder/$base.link.err"
        return 1
    fi

    local expected=0
    [ -f "$test.res" ] && expected=$(cat "$test.res")

    set +e; "$bin_file"; local got=$?; set -e

    if [ "$got" -eq "$expected" ]; then
        echo "PASS $base (exit $got)"
        return 0
    else
        echo "FAIL $base: expected exit $expected, got $got"
        return 1
    fi
}

# Count one finished test: its name and whether it passed.
tally() {
    tests=$((tests + 1))
    if [ "$2" -eq 0 ]; then
        success=$((success + 1))
    else
        failed_list+=("$(basename "$1")")
        # FAILFAST: stop and report at the first failure (default behavior is
        # unchanged — run everything, then print the summary below).
        if [ -n "$FAILFAST" ]; then
            echo ""
            echo "Passed ${success}/${tests} before failure"
            echo "Failed: ${failed_list[*]}"
            exit 1
        fi
    fi
}

all_tests=()
for test in "$TESTDIR"/test_*.sic "$TESTDIR"/test_*.c; do
    [ -e "$test" ] && all_tests+=("$test")
done

if [ "$JOBS" -le 1 ]; then
    for test in "${all_tests[@]}"; do
        rc=0; dotest "$test" || rc=$?
        tally "$test" "$rc"
    done
else
    results="$outfolder/results.$$"
    rm -rf "$results"; mkdir -p "$results"
    trap 'rm -rf "$results"' EXIT
    n=0
    for test in "${all_tests[@]}"; do
        while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n || true; done
        ( rc=0; dotest "$test" > "$results/$n.log" 2>&1 || rc=$?; echo "$rc" > "$results/$n.rc" ) &
        n=$((n + 1))
    done
    wait
    n=0
    for test in "${all_tests[@]}"; do
        cat "$results/$n.log"
        tally "$test" "$(cat "$results/$n.rc")"
        n=$((n + 1))
    done
fi

echo ""
echo "Passed ${success}/${tests}"
if [ ${#failed_list[@]} -gt 0 ]; then
    echo "Failed: ${failed_list[*]}"
fi
