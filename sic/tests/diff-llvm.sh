#!/usr/bin/env bash
# Compare two LLVM back ends: each corpus file compiled with `SIC_DUMP_LLVM`,
# which prints the LLVM module before LLVM's passes, by compiler A and by
# compiler B; the modules must be the same text (sic/design/llvm.md).
#
#   sic/tests/diff-llvm.sh                  franken: SIC_PARTS=-llvm against +llvm
#   A=cmd B=cmd sic/tests/diff-llvm.sh      any two commands (words are split)
#
# CFLAGS: the flags of every compile (default -O0). DECLS=1 compares only the
# module level: a function's body is left out (while the SIC back end has no
# bodies yet, step 3). OBJ=1 compares the objects too. Corpus: tests/*.c and
# *.sic (with their .flags; the .xfail ones are left out), c-testsuite, and
# the SQLite amalgamation ($SQLITE_DIR, default ~/install/sqlite; skipped when
# it is not there). JOBS=N runs N at once (default: the CPUs). KEEP=1 keeps
# the work directory. Exits 1 on a difference.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FRANKEN="${FRANKEN:-$ROOT/sic/target/release/sic}"
if [ -z "${A:-}" ] || [ -z "${B:-}" ]; then
    [ -x "$FRANKEN" ] || { echo "no franken compiler at $FRANKEN (sic/build.sh), or set A and B"; exit 2; }
    "$FRANKEN" -print-parts | awk '$1 == "llvm" && $2 == "yes" { f = 1 } END { exit !f }' \
        || { echo "franken has no SIC llvm stage: sic/build.sh --backend llvm"; exit 2; }
fi
A="${A:-env SIC_PARTS=-llvm $FRANKEN}"
B="${B:-env SIC_PARTS=+llvm $FRANKEN}"
JOBS="${JOBS:-$(nproc)}"
SQLITE_DIR="${SQLITE_DIR:-$HOME/install/sqlite}"
export CFLAGS="${CFLAGS:--O0}" DECLS="${DECLS:-}" OBJ="${OBJ:-}"

W="$(mktemp -d)"
[ -n "${KEEP:-}" ] && echo "work directory: $W" || trap 'rm -rf "$W"' EXIT

# One corpus entry per line: the file, a tab, its flags.
{
    for f in "$ROOT"/tests/test_*.c "$ROOT"/tests/test_*.sic; do
        [ -e "$f" ] && [ ! -e "$f.xfail" ] || continue
        flags=""; [ -f "$f.flags" ] && flags="$(cat "$f.flags")"
        printf '%s\t%s\n' "$f" "$flags"
    done
    find "$ROOT/c-testsuite/tests/single-exec" -name '*.c' 2>/dev/null | sort | sed 's/$/\t/'
    [ -f "$SQLITE_DIR/sqlite3.c" ] && printf '%s\t-w -I%s\n' "$SQLITE_DIR/sqlite3.c" "$SQLITE_DIR"
} > "$W/corpus"

# A module's text, with DECLS=1 its function bodies left out, and what only
# bodies bring in: intrinsic declarations, and the attribute groups only they use.
module() {
    if [ -n "$DECLS" ]; then
        awk '
            FNR == NR {
                if (/^(define|declare) / && !/@llvm\./) {
                    for (i = 1; i <= NF; i++) if ($i ~ /^#[0-9]+$/) used[$i] = 1
                }
                next
            }
            /^define / { print; skip = 1; next }
            skip && /^}/ { print; skip = 0; next }
            skip { next }
            /^; Function Attrs:/ { pending = $0; next }
            /^declare .*@llvm\./ { pending = ""; drop_blank = 1; next }
            /^attributes #[0-9]+ / { if (used[$2]) print; next }
            { if (pending != "") print pending; pending = ""
              if (drop_blank && $0 == "") { drop_blank = 0; next }
              drop_blank = 0; print }
        ' "$1" "$1"
    else
        cat "$1"
    fi
}

# compare N FILE FLAGS: one entry, a line `same|DIFF|DIFF-RC|DIFF-OBJ N FILE`.
compare() {
    local n="$1" f="$2" flags="$3"
    SIC_BACKEND=llvm SIC_DUMP_LLVM=1 $A $CFLAGS $flags -c "$f" -o "$W/$n.a.o" > /dev/null 2> "$W/$n.a.err"; local ra=$?
    SIC_BACKEND=llvm SIC_DUMP_LLVM=1 $B $CFLAGS $flags -c "$f" -o "$W/$n.b.o" > /dev/null 2> "$W/$n.b.err"; local rb=$?
    module "$W/$n.a.err" > "$W/$n.a"
    module "$W/$n.b.err" > "$W/$n.b"
    if [ "$ra" != "$rb" ]; then echo "DIFF-RC $n $f ($ra vs $rb)"; return 0
    elif ! cmp -s "$W/$n.a" "$W/$n.b"; then echo "DIFF $n $f"; return 0
    elif [ -n "$OBJ" ] && [ "$ra" = 0 ] && ! cmp -s "$W/$n.a.o" "$W/$n.b.o"; then echo "DIFF-OBJ $n $f"; return 0
    fi
    echo "same $n $f"
    # Only a difference is kept for looking at.
    rm -f "$W/$n".*
}
export -f compare module
export A B W

n=0
while IFS=$'\t' read -r f flags; do
    n=$((n + 1))
    printf '%s\0%s\0%s\0' "$n" "$f" "$flags"
done < "$W/corpus" | xargs -0 -n 3 -P "$JOBS" bash -c 'compare "$@"' _ > "$W/results"

total=$(wc -l < "$W/results")
diffs=$(grep -c '^DIFF' "$W/results")
echo "A: $A"
echo "B: $B"
echo "CFLAGS: $CFLAGS${DECLS:+ (DECLS: module level only)}${OBJ:+ (OBJ: objects too)}"
echo "files: $total, differing: $diffs"
if [ "$diffs" -gt 0 ]; then
    sort -k2 -n "$W/results" | grep '^DIFF' | head -n 20
    first=$(sort -k2 -n "$W/results" | grep -m1 '^DIFF' | awk '{print $2}')
    if [ -n "$first" ]; then
        echo "--- first difference (A < > B):"
        if [ -s "$W/$first.a" ] || [ -s "$W/$first.b" ]; then diff "$W/$first.a" "$W/$first.b" | head -n 30
        else tail -n 5 "$W/$first.a.err" "$W/$first.b.err"; fi
    fi
    [ -z "${KEEP:-}" ] && echo "(KEEP=1 keeps the dumps)"
    exit 1
fi
