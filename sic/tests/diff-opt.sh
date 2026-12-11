#!/usr/bin/env bash
# Compare two optimizers: each corpus file's IR after the IR passes
# (`--emit-sir`), by compiler A and by compiler B; the `.sir` files must be
# the same bytes (sic/design/opt.md).
#
#   sic/tests/diff-opt.sh                   franken: SIC_PARTS=-opt against +opt
#   PARTS=+opt.dce sic/tests/diff-opt.sh    B with these SIC_PARTS instead
#   A=cmd B=cmd sic/tests/diff-opt.sh       any two commands (words are split)
#
# CFLAGS: the flags of every compile (default -O2). OBJ=1 compares the
# objects too. Corpus: tests/*.c and *.sic (with their .flags; the .xfail
# ones are left out), c-testsuite, and the SQLite amalgamation ($SQLITE_DIR,
# default ~/install/sqlite; skipped when it is not there). JOBS=N runs N at
# once (default: the CPUs). SKIP=regex leaves out the files it matches
# (test_0662 needs about 16 GB in Rust at -O2). KEEP=1 keeps the work
# directory. On a difference it shows the first one as a diff of the two
# `--dump-sir` texts, and exits 1.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FRANKEN="${FRANKEN:-$ROOT/sic/target/release/sic}"
PARTS="${PARTS:-+opt}"
if [ -z "${A:-}" ] || [ -z "${B:-}" ]; then
    [ -x "$FRANKEN" ] || { echo "no franken compiler at $FRANKEN (sic/build.sh), or set A and B"; exit 2; }
    SIC_PARTS="$PARTS" "$FRANKEN" -print-parts > /dev/null || exit 2
fi
A="${A:-env SIC_PARTS=-opt $FRANKEN}"
B="${B:-env SIC_PARTS=$PARTS $FRANKEN}"
JOBS="${JOBS:-$(nproc)}"
SQLITE_DIR="${SQLITE_DIR:-$HOME/install/sqlite}"
export CFLAGS="${CFLAGS:--O2}" OBJ="${OBJ:-}"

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
if [ -n "${SKIP:-}" ]; then
    grep -v -E "$SKIP" "$W/corpus" > "$W/corpus.kept"
    mv "$W/corpus.kept" "$W/corpus"
fi

# compare N FILE FLAGS: one entry, a line
# `same|DIFF|DIFF-RC|DIFF-ERR|DIFF-OBJ N FILE`.
compare() {
    local n="$1" f="$2" flags="$3"
    $A $CFLAGS $flags --emit-sir "$f" -o "$W/$n.a.sir" > /dev/null 2> "$W/$n.a.err"; local ra=$?
    $B $CFLAGS $flags --emit-sir "$f" -o "$W/$n.b.sir" > /dev/null 2> "$W/$n.b.err"; local rb=$?
    if [ "$ra" != "$rb" ]; then echo "DIFF-RC $n $f ($ra vs $rb)"; return 0
    elif [ "$ra" = 0 ] && ! cmp -s "$W/$n.a.sir" "$W/$n.b.sir"; then echo "DIFF $n $f"; return 0
    # Both failed: with the same message (an asm "impossible constraint").
    elif [ "$ra" != 0 ] && ! cmp -s "$W/$n.a.err" "$W/$n.b.err"; then echo "DIFF-ERR $n $f"; return 0
    elif [ -n "$OBJ" ] && [ "$ra" = 0 ]; then
        $A $CFLAGS $flags -c "$f" -o "$W/$n.a.o" > /dev/null 2>&1
        $B $CFLAGS $flags -c "$f" -o "$W/$n.b.o" > /dev/null 2>&1
        cmp -s "$W/$n.a.o" "$W/$n.b.o" || { echo "DIFF-OBJ $n $f"; return 0; }
    fi
    echo "same $n $f"
    # Only a difference is kept for looking at.
    rm -f "$W/$n".*
}
export -f compare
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
echo "CFLAGS: $CFLAGS${OBJ:+ (OBJ: objects too)}"
echo "files: $total, differing: $diffs"
# A run that was stopped (out of memory, say) is no pass.
expected=$(wc -l < "$W/corpus")
if [ "$total" -ne "$expected" ]; then
    echo "incomplete: $total of $expected files compared"
    exit 2
fi
if [ "$diffs" -gt 0 ]; then
    sort -k2 -n "$W/results" | grep '^DIFF' | head -n 20
    first=$(sort -k2 -n "$W/results" | grep -m1 '^DIFF' | awk '{print $2}')
    if [ -n "$first" ]; then
        echo "--- first difference (A < > B):"
        if [ -s "$W/$first.a.sir" ] && [ -s "$W/$first.b.sir" ]; then
            dump="${FRANKEN} --dump-sir"
            diff <($dump "$W/$first.a.sir") <($dump "$W/$first.b.sir") | head -n 30
        else
            tail -n 5 "$W/$first.a.err" "$W/$first.b.err"
        fi
    fi
    [ -z "${KEEP:-}" ] && echo "(KEEP=1 keeps the files)"
    exit 1
fi
