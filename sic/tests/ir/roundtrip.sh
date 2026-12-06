#!/usr/bin/env bash
# sic/design/sir.md, test 3 without franken: the bootstrap compiler writes a
# .sir of each compile test (tests/*.c, tests/*.sic) at -O0 -g and at -O2,
# and of the SQLite amalgamation when $SQLITE names sqlite3.c; ir_test reads
# each with the SIC reader and writes it again, which must give the same bytes.
#
#   sic/tests/ir/roundtrip.sh [release|debug]
#
# Run sic/build.sh first: it builds the cbor and ir modules.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PROFILE="${1:-release}"
SIC="${SIC:-$ROOT/siccomp/target/$PROFILE/sic}"
export SIC_MODULE_PATH="$ROOT/sic/cbor:$ROOT/sic/ir${SIC_MODULE_PATH:+:$SIC_MODULE_PATH}"
OUT="$(mktemp -d)"
trap 'rm -rf -- "$OUT"' EXIT

"$SIC" -O2 "$ROOT/sic/tests/ir/ir_test.sic" -o "$OUT/ir_test"
cd "$ROOT"
for opt in "-O0 -g" "-O2"; do
    dir="$OUT/${opt// /}"
    mkdir -p "$dir"
    # A test that does not compile (some need flags or are expected failures)
    # has no file; the compile tests cover those.
    ls tests/*.c tests/*.sic | xargs -P "$(nproc)" -I{} \
        sh -c '"$1" $2 -w --emit-sir "$3" -o "$4/$(basename "$3").sir" 2>/dev/null || true' \
        sh "$SIC" "$opt" {} "$dir"
    if [ -n "${SQLITE:-}" ]; then
        "$SIC" $opt -w --emit-sir "$SQLITE" -o "$dir/sqlite3.c.sir"
    fi
    out="$("$OUT/ir_test" "$dir"/*.sir)" && ok=1 || ok=0
    grep '^FAIL' <<<"$out" | head -20 || true
    echo ">> $opt: $(tail -n 1 <<<"$out")"
    [ "$ok" = 1 ] || exit 1
done
