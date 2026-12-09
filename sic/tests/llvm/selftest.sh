#!/usr/bin/env bash
# Runs llvm::SelfTest (sic/llvm/selftest.sic): calls through llvmc.sic build,
# verify and emit a small module; its text must be selftest.expected.
# Builds the module in a temporary copy, with the bootstrap compiler.
#   sic/tests/llvm/selftest.sh [sic]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SIC="${1:-$ROOT/siccomp/target/release/sic}"
LLVM_CONFIG="${LLVM_CONFIG:-$(command -v llvm-config-21 || command -v llvm-config || true)}"
[ -n "$LLVM_CONFIG" ] || { echo "selftest.sh: no llvm-config (LLVM 21)" >&2; exit 2; }
LIBDIR="$("$LLVM_CONFIG" --libdir)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cp -r "$ROOT/sic/llvm" "$tmp/llvm"
# The libraries the module imports (sic/build.sh builds them first).
export SIC_MODULE_PATH="$ROOT/sic/cbor:$ROOT/sic/ir${SIC_MODULE_PATH:+:$SIC_MODULE_PATH}"
"$SIC" -O2 --emit-module "$tmp/llvm"
printf 'import std;\nimport llvm;\nint main() { std::Print("{}", llvm::SelfTest()); return 0; }\n' > "$tmp/t.sic"
SIC_MODULE_PATH="$tmp/llvm:$SIC_MODULE_PATH" "$SIC" "$tmp/t.sic" -o "$tmp/t" -L"$LIBDIR" -lLLVM-21 -Wl,-rpath,"$LIBDIR"
"$tmp/t" > "$tmp/out"
if diff -u "$ROOT/sic/tests/llvm/selftest.expected" "$tmp/out"; then
    echo "llvm::SelfTest: the module built through llvmc.sic is as expected"
else
    echo "llvm::SelfTest: differs" >&2
    exit 1
fi
