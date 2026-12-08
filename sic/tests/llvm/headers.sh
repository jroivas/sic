#!/usr/bin/env bash
# Checks sic/llvm/llvmc.sic, LLVM-C declared by hand, against LLVM's own
# headers (sic/design/llvm.md): it becomes a C file after the headers, where
#   - each `extern` declaration, `struct` and `typedef` is repeated as it is
#     (a declaration that differs is a conflicting-types error);
#   - each enum value, and each `const` flag, is a _Static_assert;
#   - a typedef marked "headers.sh checks its size" (an enum there, integer
#     constants here) is a size check instead.
# Needs LLVM 21's llvm-config (or $LLVM_CONFIG) and gcc.
#   sic/tests/llvm/headers.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$ROOT/sic/llvm/llvmc.sic"
LLVM_CONFIG="${LLVM_CONFIG:-$(command -v llvm-config-21 || command -v llvm-config || true)}"
[ -n "$LLVM_CONFIG" ] || { echo "headers.sh: no llvm-config (LLVM 21)" >&2; exit 2; }
INC="$("$LLVM_CONFIG" --includedir)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

{
    echo '#include <stdint.h>'
    echo '#include <stddef.h>'
    for h in Core DebugInfo Target TargetMachine Analysis Error Transforms/PassBuilder; do
        echo "#include <llvm-c/$h.h>"
    done
    echo 'typedef int8_t i8; typedef int16_t i16; typedef int32_t i32; typedef int64_t i64;'
    echo 'typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;'
    echo 'typedef size_t usize;'
    awk '
        /^module / { next }
        /headers\.sh checks its size/ {
            name = $3; sub(/;.*/, "", name)
            printf "_Static_assert(sizeof(%s) == sizeof(%s), \"%s\");\n", name, $2, name
            next
        }
        /^enum [A-Za-z0-9_]+ *\{/ { in_enum = $2; printf "_Static_assert(sizeof(%s) == 4, \"%s\");\n", in_enum, in_enum; next }
        in_enum != "" && /^\};/ { in_enum = ""; next }
        in_enum != "" && /=/ {
            line = $0; gsub(/[ ,]/, "", line); split(line, kv, "=")
            printf "_Static_assert(%s == %s, \"%s\");\n", kv[1], kv[2], kv[1]
            next
        }
        /^const [A-Za-z0-9_]+ [A-Za-z0-9_]+ = / {
            v = $5; sub(/;.*/, "", v)
            printf "_Static_assert(%s == %s, \"%s\");\n", $3, v, $3
            next
        }
        # `f()` is no prototype in C: it would match any parameters.
        /^extern / { sub(/\(\);/, "(void);"); print; next }
        /^(typedef|struct) / { print }
    ' "$SRC"
} > "$tmp/check.c"

n_fn=$(grep -c '^extern ' "$SRC")
n_val=$(grep -c '_Static_assert' "$tmp/check.c")
if gcc -std=c11 -fsyntax-only -Werror -I"$INC" "$tmp/check.c" 2> "$tmp/err"; then
    echo "llvmc.sic: $n_fn functions and $n_val enum values and sizes agree with LLVM's headers ($INC)"
else
    cat "$tmp/err" >&2
    echo "llvmc.sic: does not match LLVM's headers" >&2
    exit 1
fi
