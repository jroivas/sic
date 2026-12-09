#!/usr/bin/env bash
# Module system round-trip tests (sic.md §"Imports"). The single-file
# compiletest harness cannot build a module and then import it, so this script
# exercises the compiled-manifest path end to end: build a `module`, emit its
# `module_<name>.smod`, then compile a consumer that `import`s it namespaced,
# selectively, and renamed — and run the result.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
# Profile, as with ./build.sh: `./moduletest.sh [release|debug] [...]` or
# PROFILE=release; default debug. An explicit SIC=/path/to/sic wins. SIC is
# exported so nested runs (CPP_MODE=both) test the same binary.
PROFILE="${PROFILE:-debug}"
case "${1:-}" in release|debug) PROFILE="$1"; shift ;; esac
case "$PROFILE" in release|debug) ;; *) echo "unknown profile '$PROFILE' (release, debug)"; exit 2 ;; esac
SIC="${SIC:-$ROOT/siccomp/target/$PROFILE/sic}"
if [ ! -x "$SIC" ]; then echo "no compiler at $SIC — build it: ./build.sh $PROFILE"; exit 2; fi
export SIC
echo "compiler: $SIC ($PROFILE, built $(date -r "$SIC" '+%Y-%m-%d %H:%M'), $("$SIC" --version 2>/dev/null | head -1 || echo 'version unknown'))"
CC="${CC:-cc}"
# Guard against testing a stale compiler: warn when any compiler source is
# newer than the binary under test (e.g. only the release build was rebuilt).
if [ -x "$SIC" ] && [ -d "$ROOT/siccomp/crates" ]; then
    newer="$(find "$ROOT/siccomp/crates" -name '*.rs' -newer "$SIC" -print -quit 2>/dev/null)"
    [ -n "$newer" ] && echo "WARNING: $SIC is older than $newer — rebuild it (cargo build / ./build.sh)" >&2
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
        export SIC_CPP="$ROOT/sic-cpp/sic-cpp"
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
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pass=0; fail=0
ok()   { echo "PASS $1"; pass=$((pass+1)); }
bad()  { echo "FAIL $1: $2"; fail=$((fail+1)); }

cd "$WORK" || exit 1

# ── A module and a consumer ──────────────────────────────────────────────────
cat > math.sic <<'EOF'
module math;
int meaning = 42;
static int hidden = 7;          // static: not exported
int sq(int x){ return x * x; }
int addv(int a, int b){ return a + b; }
EOF

cat > app.sic <<'EOF'
import math;
import math.sq as square;
int main(){
    int a = math.sq(5);         // 25
    int b = square(4);          // 16 (renamed)
    return math.addv(a, b);     // 41
}
EOF

# 1. Building the module emits object + manifest.
if ! "$SIC" -c math.sic -o math.o 2>err; then
    bad "build-module" "compile failed: $(cat err)"
else
    [ -f module_math.smod ] && ok "manifest-emitted" || bad "manifest-emitted" "no module_math.smod"
fi

# 2. The manifest lists exports (mangled) but not the static symbol.
if grep -q "math_sq" module_math.smod && ! grep -q "hidden" module_math.smod; then
    ok "manifest-exports"
else
    bad "manifest-exports" "unexpected manifest:\n$(cat module_math.smod)"
fi

# 3. Consumer imports (namespaced + renamed) compile, link, and run.
if "$SIC" app.sic math.o -I. -o app 2>err; then
    ./app; got=$?
    [ "$got" -eq 41 ] && ok "import-run" || bad "import-run" "expected 41, got $got"
else
    bad "import-run" "compile/link failed: $(cat err)"
fi

# 4. A triple mismatch is a hard error (no source fallback).
sed 's/x86_64[^ ]*/some-other-triple/' module_math.smod > wrong.smod
mv module_math.smod good.smod && mv wrong.smod module_math.smod
if "$SIC" app.sic math.o -I. -o app2 2>err; then
    bad "triple-mismatch" "expected hard error, but it compiled"
else
    grep -q "built for target" err && ok "triple-mismatch" \
        || bad "triple-mismatch" "wrong error: $(cat err)"
fi
mv good.smod module_math.smod

# 5. Link flags recorded in a manifest are folded into a consumer's link.
cat > mlib.sic <<'EOF'
#include <math.h>
module mlib;
double droot(double x){ return sqrt(x); }
EOF
cat > useml.sic <<'EOF'
import mlib;
int main(){ return (int) mlib.droot(49.0); }   // 7
EOF
"$SIC" -c mlib.sic -o mlib.o -lm 2>err
if grep -q "^link -lm" module_mlib.smod; then
    # NOTE: no -lm on the consumer command line; it must come from the manifest.
    if "$SIC" useml.sic mlib.o -I. -o useml 2>err; then
        ./useml; got=$?
        [ "$got" -eq 7 ] && ok "link-fold" || bad "link-fold" "expected 7, got $got"
    else
        bad "link-fold" "link failed: $(cat err)"
    fi
else
    bad "link-fold" "manifest missing 'link -lm':\n$(cat module_mlib.smod)"
fi

# 6. Multi-file folder module: two files, one module, a cross-file call. The
#    consumer links only with `-I` (the archive is self-linking via the manifest).
mkdir -p geo
cat > geo/core.sic <<'EOF'
module geo;
int power(int x){ return x * x; }
EOF
cat > geo/support.sic <<'EOF'
module geo;
int double_power(int x){ return power(x) + power(x); }   /* cross-file */
EOF
if ! "$SIC" --emit-module geo 2>err; then
    bad "folder-module" "emit failed: $(cat err)"
else
    if [ -f geo/libgeo.a ] && [ -f geo/libgeo.so ] && [ -f geo/module_geo.h ] && [ -f geo/module_geo.def ]; then
        ok "folder-artifacts"
    else
        bad "folder-artifacts" "missing archive/shared-lib/header/def in geo/"
    fi
    cat > usegeo.sic <<'EOF'
import geo;
int main(){ return geo.double_power(5); }   /* 25+25 = 50 */
EOF
    if "$SIC" usegeo.sic -Igeo -o usegeo 2>err; then
        ./usegeo; got=$?
        [ "$got" -eq 50 ] && ok "folder-import-run" || bad "folder-import-run" "expected 50, got $got"
    else
        bad "folder-import-run" "compile/link failed: $(cat err)"
    fi
fi

# 6a. The files of a folder module are parsed one by one but share what the
#     parser must know: a sibling's types (struct, enum, typedef), generic
#     functions and macros. A `static` is its file's own, as in C (two files
#     may each have one; a sibling cannot call it); `private` is shared by the
#     module's files but not exported. Each was a parse error, or (two statics
#     of one name) silently one function for both files.
mkdir -p fmod
cat > fmod/a.sic <<'EOF'
module fmod;
struct Pair { int a; int b; };
enum Color { Red, Green, Blue };
typedef int (*binop)(int, int);
macro_rules twice {
    ($x:expr) => ( $x * 2 );
}
T Same<T>(T x) { return x; }
static int helper() { return 1; }
static int count = 10;
private int Shared(int x) { return x * 100; }
private int g_shared = 5;
int A() { count++; return helper() + count; }        // 1 + 11
int Add(int x, int y) { return x + y; }
EOF
cat > fmod/b.sic <<'EOF'
module fmod;
static int helper() { return 2; }
static int count = 20;
int B() { count++; return helper() + count; }        // 2 + 21
int C()
{
    Pair p;
    p.a = 3;
    p.b = 4;
    Color c = Color::Blue;
    binop f = Add;
    return f(p.a, p.b) + (int)c + twice(1) + Same<int>(0) + Shared(1) + g_shared;   // 7 + 2 + 2 + 0 + 100 + 5
}
EOF
if "$SIC" --emit-module fmod 2>err; then
    ok "folder-module-shared-types"
    cat > usefmod.sic <<'EOF'
import fmod;
int main() { return fmod::A() + fmod::B() + fmod::C(); }   /* 12 + 23 + 116 = 151 */
EOF
    if "$SIC" usefmod.sic -Ifmod -o usefmod 2>err; then
        ./usefmod; got=$?
        [ "$got" -eq 151 ] && ok "folder-module-file-statics" || bad "folder-module-file-statics" "expected 151, got $got"
    else
        bad "folder-module-file-statics" "compile/link failed: $(cat err)"
    fi
    printf 'import fmod;\nint main() { return fmod::Shared(1); }\n' > privfmod.sic
    "$SIC" privfmod.sic -Ifmod -o privfmod 2>err && bad "folder-module-private" "a private function was exported" \
        || { grep -q "no exported symbol 'Shared'" err && ok "folder-module-private" || bad "folder-module-private" "wrong error: $(cat err)"; }
else
    bad "folder-module-shared-types" "emit failed: $(cat err)"
fi
mkdir -p fmodbad
printf 'module fmodbad;\nstatic int hidden() { return 1; }\n' > fmodbad/a.sic
printf 'module fmodbad;\nint B() { return hidden(); }\n' > fmodbad/b.sic
"$SIC" --emit-module fmodbad 2>err && bad "folder-module-static-is-file-local" "a sibling's static was called" \
    || { grep -q "unknown function 'hidden'" err && ok "folder-module-static-is-file-local" || bad "folder-module-static-is-file-local" "wrong error: $(cat err)"; }
mkdir -p fmoddup
printf 'module fmoddup;\nint F() { return 1; }\n' > fmoddup/a.sic
printf 'module fmoddup;\nint F() { return 2; }\n' > fmoddup/b.sic
"$SIC" --emit-module fmoddup 2>err && bad "folder-module-redefinition" "compiled" \
    || { grep -q "redefinition of 'F'" err && ok "folder-module-redefinition" || bad "folder-module-redefinition" "wrong error: $(cat err)"; }
# A function sees the globals and constants of a file after its own (they
# were declared in file order, so only an earlier file's were known).
mkdir -p fmodorder
printf 'module fmodorder;\nint H() { g++; return g + (int)K; }\n' > fmodorder/a.sic
printf 'module fmodorder;\nint g = 3;\nconst u32 K = 40;\n' > fmodorder/b.sic
if "$SIC" --emit-module fmodorder 2>err; then
    got=
    printf 'import fmodorder;\nint main() { return fmodorder::H(); }\n' > usefmodorder.sic
    "$SIC" usefmodorder.sic -Ifmodorder -o usefmodorder 2>err && { ./usefmodorder; got=$?; }
    [ "${got:-0}" -eq 44 ] && ok "folder-module-later-globals" || bad "folder-module-later-globals" "expected 44, got ${got:-} $(cat err)"
else
    bad "folder-module-later-globals" "emit failed: $(cat err)"
fi
# `struct X;` makes `X` a type: opaque when no file defines it, the definition
# when a sibling does.
mkdir -p fmodfwd
printf 'module fmodfwd;\nstruct Handle;\nstruct Node;\nint Count(Handle *h) { return h == NULL ? 0 : 1; }\nint Sum(Node *n) { return n->a + n->b; }\n' > fmodfwd/a.sic
printf 'module fmodfwd;\nstruct Node { int a; int b; };\nint Run() { Node n; n.a = 40; n.b = 2; return Sum(&n) + Count(NULL) + Count((Handle *)&n); }\n' > fmodfwd/b.sic
if "$SIC" --emit-module fmodfwd 2>err; then
    got=
    printf 'import fmodfwd;\nint main() { return fmodfwd::Run(); }\n' > usefmodfwd.sic
    "$SIC" usefmodfwd.sic -Ifmodfwd -o usefmodfwd 2>err && { ./usefmodfwd; got=$?; }
    [ "${got:-0}" -eq 43 ] && ok "folder-module-forward-struct" || bad "folder-module-forward-struct" "expected 43, got ${got:-} $(cat err)"
else
    bad "folder-module-forward-struct" "emit failed: $(cat err)"
fi

# A namespace's statics are their file's too, by a bare name inside the
# namespace or a qualified one.
mkdir -p fmodns
printf 'module fmodns;\nnamespace n { static int h() { return 1; } int A() { return h(); } }\nstatic int h() { return 50; }\nint A2() { return n::h() + h(); }\n' > fmodns/a.sic
printf 'module fmodns;\nnamespace n { static int h() { return 2; } static int k = 7; int B() { return h() + k; } }\nint B2() { return n::h(); }\n' > fmodns/b.sic
printf 'import fmodns;\nint main() { return fmodns::n::A() * 1000 + fmodns::n::B() * 100 + fmodns::A2() - fmodns::B2(); }\n' > usefmodns.sic
if "$SIC" --emit-module fmodns 2>err && "$SIC" usefmodns.sic -Ifmodns -o usefmodns 2>err; then
    ./usefmodns; got=$?
    # 1000 + 900 + 51 - 2 = 1949, as an exit status 1949 % 256 = 157
    [ "$got" -eq 157 ] && ok "folder-module-namespace-statics" || bad "folder-module-namespace-statics" "expected 157, got $got"
else
    bad "folder-module-namespace-statics" "$(cat err)"
fi

# 6b. A module's shared object with sic's weak runtime functions (here the
#     stringbuilder's), with every back end: its code is -fPIC code, so a
#     definition that may be preempted is not reached directly (LLVM made it
#     a PC32 relocation the link of libsbm.so refused).
for b in $("$SIC" -print-backends); do
    mkdir -p "sbm-$b"
    cat > "sbm-$b/sbm.sic" <<'EOF'
module sbm;
int joined(int n) { stringbuilder b; b.append("ab"); b.append("cd"); string s = b.build(); return (int)s.size + n; }
EOF
    if "$SIC" -fbackend=$b --emit-module "sbm-$b" 2>err && [ -f "sbm-$b/libsbm.so" ]; then
        ok "module-weak-runtime-$b"
    else
        bad "module-weak-runtime-$b" "$(head -3 err)"
    fi
done

# 7. A C translation unit consumes the module through the generated header.
cat > cuser.c <<'EOF'
#include "module_geo.h"
int main(void){ return geo_double_power(6); }   /* 36+36 = 72 */
EOF
if "$CC" cuser.c -Igeo -Lgeo -Wl,-rpath,"$WORK/geo" -lgeo -o cuser 2>err; then
    ./cuser; got=$?
    [ "$got" -eq 72 ] && ok "c-consumer" || bad "c-consumer" "expected 72, got $got"
else
    bad "c-consumer" "cc failed: $(cat err)"
fi

# 7b. An `ms_abi` export keeps its calling convention: in the manifest
#     (`@cc:win64`) for a SIC importer, and in the generated C header. Both
#     called it as System V.
mkdir -p efim
cat > efim/efim.sic <<'EOF'
module efim;
__attribute__((ms_abi)) long sub3(long a, long b, long c) { return a - b - c; }
EOF
cat > useefim.sic <<'EOF'
import efim;
int main(){ return (int)efim.sub3(50, 5, 3); }
EOF
cat > cefim.c <<'EOF'
#include "module_efim.h"
int main(void){ return (int)efim_sub3(50, 5, 3); }
EOF
if "$SIC" --emit-module efim 2>err && "$SIC" useefim.sic -Iefim -o useefim 2>>err \
    && "$CC" cefim.c -Iefim -Lefim -Wl,-rpath,"$WORK/efim" -lefim -o cefim 2>>err; then
    ./useefim; a=$?; ./cefim; b=$?
    [ "$a" -eq 42 ] && [ "$b" -eq 42 ] && ok "ms-abi-export" || bad "ms-abi-export" "expected 42 42, got $a $b"
else
    bad "ms-abi-export" "$(head -3 err)"
fi

# 8. The `std` library (`import std;`): an ordinary SIC module, built with the
#    compiler (`--emit-module`) and resolved through its manifest via the module
#    search path (`$SIC_MODULE_PATH`) — no blessed special case. `std.Fmt`/`Print`/
#    `Println` are plain calls; formatting is done in SIC by dispatching on each
#    arg's runtime type. Verified by stdout + exit code, both dynamic and -static.
STD_SRC="$ROOT/lib/std"
mkdir -p sysroot
cp "$STD_SRC"/*.sic sysroot/
[ -f "$STD_SRC/module.conf" ] && cp "$STD_SRC/module.conf" sysroot/
if "$SIC" --emit-module sysroot 2>err && [ -f sysroot/module_std.smod ]; then
    ok "std-build"
else
    bad "std-build" "emit-module failed: $(cat err)"
fi
export SIC_MODULE_PATH="$WORK/sysroot"
cat > stduser.sic <<'EOF'
import std;
int main() {
    string who = "World";
    bigint meaning = 42;
    fixed half = 0.5;
    string f = std.Fmt("Hello {}! Meaning {}! Half {}!", who, meaning, half);
    std.Println("{}", f);
    std.Println("i={} s={} f={} b={} nb={}", 7, who, 3.5, true, false);
    std.Println("{{}} {}", 1);                      // literal {} then 1
    return (int) f.length;                          // "Hello World! Meaning 42! Half 0.500000000000000000!"
}
EOF
want=$'Hello World! Meaning 42! Half 0.500000000000000000!\ni=7 s=World f=3.5 b=true nb=false\n{} 1'
# Dynamic (default): links libstd.so, found at run time via the manifest rpath.
if "$SIC" -x sic stduser.sic -o stduser 2>err; then
    out="$(./stduser)"; got=$?
    if [ "$out" = "$want" ]; then ok "std-output"; else bad "std-output" "got:\n$out"; fi
    [ "$got" -eq 51 ] && ok "std-exit" || bad "std-exit" "expected 51, got $got"
    ldd stduser 2>/dev/null | grep -q "libstd.so" && ok "std-dynamic" \
        || bad "std-dynamic" "expected a dynamic libstd.so dependency"
else
    bad "std-run" "compile/link failed: $(cat err)"
fi
# Static: links libstd.a; the binary has no libstd.so dependency.
if "$SIC" -x sic -static stduser.sic -o stduser_s 2>err; then
    out="$(./stduser_s)"
    if [ "$out" = "$want" ]; then ok "std-static-output"; else bad "std-static-output" "got:\n$out"; fi
    ldd stduser_s 2>&1 | grep -q "libstd.so" \
        && bad "std-static" "unexpected libstd.so dependency in a -static build" \
        || ok "std-static"
else
    bad "std-static" "static compile/link failed: $(cat err)"
fi

# std::Thread (lib/std/thread.sic): Spawn/Create/Join/Detach/Id/Sleep/Yield; eight
# threads add to one counter atomically, a detached thread frees itself. The
# closures cross threads, so their reference counts must be atomic.
cat > stdthread.sic <<'EOF'
// std::Thread: Spawn (closure), Create (closure + list arguments), Join,
// Detach, Id, Sleep, Yield. Several threads add to one counter atomically; a
// detached thread frees itself. Returns 42.
import std;

atomic int counter = 0;
atomic int detached_done = 0;

int join(std::thread::Status st)
{
    match (st) {
        std::thread::Status::Created(t): {
            match (std::thread::Join(t)) {
                std::thread::Status::Joined: return 1;
                _: return 0;
            }
        }
        _: return 0;
    }
}

int main()
{
    u64 main_id = std::thread::Id();
    int joined = 0;

    // Eight closures, each capturing its own increment.
    for (int i = 1; i <= 8; i++) {
        int add = i;
        joined += join(std::thread::Spawn([add]() {
            for (int k = 0; k < 1000; k++) counter += add;
            std::thread::Yield();
        }));
    }
    if (joined != 8 || counter != 36000) return 1;

    // Arguments through a list.
    list args;
    args.add(40);
    args.add(2);
    int sum = 0;
    int *psum = &sum;
    u64 *other = new u64();
    joined = join(std::thread::Create([psum, other](list a) {
        int x = a[0];
        int y = a[1];
        *psum = x + y;
        *other = std::thread::Id();
    }, args));
    if (joined != 1 || sum != 42 || *other == main_id) return 2;
    del other;

    // A detached thread runs to completion on its own and frees itself.
    match (std::thread::Spawn([]() { std::thread::Sleep(10); detached_done++; })) {
        std::thread::Status::Created(t): {
            match (std::thread::Detach(t)) {
                std::thread::Status::Detached: {}
                _: return 3;
            }
        }
        _: return 4;
    }
    for (int w = 0; w < 500 && detached_done == 0; w++) std::thread::Sleep(2);
    if (detached_done != 1) return 5;

    match (std::thread::Join(NULL)) {
        std::thread::Status::InvalidObject: {}
        _: return 6;
    }
    return 42;
}
EOF
for mode in "" "-static"; do
    if "$SIC" $mode stdthread.sic -o stdthread 2>err; then
        ./stdthread; got=$?
        [ "$got" -eq 42 ] && ok "std-thread$mode" || bad "std-thread$mode" "expected 42, got $got"
    else
        bad "std-thread$mode" "compile/link failed: $(cat err)"
    fi
done

# ── module.conf: cflags / ldflags / pkg-config packages for a folder module ──
# The module compiles with the conf's -D/-I (an include dir relative to the
# module), links libm into lib<name>.so and its manifest, and takes a package's
# --cflags/--libs from pkg-config (a local .pc via PKG_CONFIG_PATH). A consumer
# needs no flags; an unknown key and a missing package are reported.
mkdir -p confmod/inc pc
cat > confmod/inc/scale.h <<'EOF'
#define SCALE 2
EOF
cat > confmod/geo.sic <<'EOF'
module geo;
#include <math.h>
#include "scale.h"
double hyp(double a, double b) { return sqrt(a * a + b * b) * SCALE + BONUS + PKG_BONUS; }
EOF
cat > confmod/module.conf <<'EOF'
# geo build settings
cflags   = -DBONUS=10 -Iinc       # relative to the module dir
ldflags  = -lm
packages = sicfakepkg
EOF
cat > pc/sicfakepkg.pc <<'EOF'
Name: sicfakepkg
Description: test package for module.conf
Version: 1.0
Cflags: -DPKG_BONUS=22
Libs: -lm
EOF
cat > confuse.sic <<'EOF'
import geo;
int main() { return (int) geo::hyp(3.0, 4.0); }   // 5*2 + 10 + 22 = 42
EOF
if PKG_CONFIG_PATH="$WORK/pc" "$SIC" --emit-module confmod 2>err; then
    if grep -q "^link .* -lm" confmod/module_geo.smod && readelf -d confmod/libgeo.so 2>/dev/null | grep -q "libm.so"; then
        ok "module-conf-build"
    else
        bad "module-conf-build" "no -lm in manifest/libgeo.so:\n$(grep ^link confmod/module_geo.smod)"
    fi
    for mode in "" "-static"; do
        if "$SIC" $mode confuse.sic -Iconfmod -o confuse 2>err; then
            ./confuse; got=$?
            [ "$got" -eq 42 ] && ok "module-conf-run$mode" || bad "module-conf-run$mode" "expected 42, got $got"
        else
            bad "module-conf-run$mode" "compile/link failed: $(cat err)"
        fi
    done
else
    bad "module-conf-build" "emit-module failed: $(cat err)"
fi
mkdir -p confbad && cp confmod/geo.sic confbad/ && printf 'cflag = -DX\n' > confbad/module.conf
"$SIC" --emit-module confbad 2>err && bad "module-conf-badkey" "accepted an unknown key" \
    || { grep -q "unknown key 'cflag'" err && ok "module-conf-badkey" || bad "module-conf-badkey" "wrong error: $(cat err)"; }
printf 'packages = sic-no-such-package\n' > confbad/module.conf
"$SIC" --emit-module confbad 2>err && bad "module-conf-nopkg" "accepted a missing package" \
    || { grep -q "sic-no-such-package" err && ok "module-conf-nopkg" || bad "module-conf-nopkg" "wrong error: $(cat err)"; }

# ── Struct methods across a module boundary ─────────────────────────────────
# A module's struct methods are exported (`method S m symbol` in the manifest)
# so a consumer's `obj.m()` works — it used to fail with "no field 'm' in type"
# (std::random's `g.gen64()`). Value and pointer receivers, arguments, a method
# calling a method, and a struct (sret) return; dynamic and -static.
mkdir -p methmod
cat > methmod/counter.sic <<'EOF'
module ctr;
namespace counter {
    struct Pair { i64 a; i64 b; };
    struct Counter {
        i64 n;
        i64 step;
        i64 next(struct Counter *self) { self->n += self->step; return self->n; }
        i64 skip(struct Counter *self, i64 k) { for (i64 i = 0; i < k; i++) self->next(); return self->n; }
        Pair both(struct Counter *self) { Pair p; p.a = self->n; p.b = self->step; return p; }
    };
    Counter make(i64 step) { Counter c; c.n = 0; c.step = step; return c; }
}
EOF
cat > methuse.sic <<'EOF'
import ctr;
int main() {
    auto c = ctr::counter::make(3);
    c.next();                         // 3   (value receiver)
    c.skip(4);                        // 15
    ctr::counter::Counter *p = &c;
    p->next();                        // 18  (pointer receiver)
    ctr::counter::Pair q = c.both();  // {18, 3}  (struct return)
    return (int)(q.a + q.b * 8);      // 18 + 24 = 42
}
EOF
if "$SIC" --emit-module methmod 2>err && grep -q "^method counter__Counter skip " methmod/module_ctr.smod; then
    for mode in "" "-static"; do
        if "$SIC" $mode methuse.sic -Imethmod -o methuse 2>err; then
            ./methuse; got=$?
            [ "$got" -eq 42 ] && ok "module-methods$mode" || bad "module-methods$mode" "expected 42, got $got"
        else
            bad "module-methods$mode" "compile/link failed: $(cat err)"
        fi
    done
else
    bad "module-methods" "module build / manifest failed: $(cat err) $(grep ^method methmod/module_ctr.smod)"
fi

# ── A module's type named without its module path ───────────────────────────
# `Counter *p = …` / `Counter c;` / `sizeof(Counter)` / a `Counter *` parameter
# in a consumer must say the type needs its module path (they reported "not an
# lvalue", "undefined name", a silent sizeof of 4, "expected RParen").
hint_ok=1
for body in 'auto c = ctr::counter::make(1); Counter *p = &c; return 0;' \
            'Counter c; return 0;' 'return (int)sizeof(Counter);'; do
    printf 'import ctr;\nint main() { %s }\n' "$body" > hint.sic
    "$SIC" hint.sic -Imethmod -o hint 2>err && { hint_ok=0; echo "  compiled: $body"; }
    grep -q "write 'ctr::counter::Counter'" err || { hint_ok=0; echo "  no hint for: $body: $(cat err)"; }
done
printf 'import ctr;\nint f(Counter *p) { return 0; }\nint main() { return 0; }\n' > hint.sic
"$SIC" hint.sic -Imethmod -o hint 2>err && hint_ok=0
grep -q "unknown type name 'Counter'" err || { hint_ok=0; echo "  param: $(cat err)"; }
[ "$hint_ok" -eq 1 ] && ok "module-type-hint" || bad "module-type-hint" "see above"

# ── Generic-enum instances across a module boundary ─────────────────────────
# A module function returning `Option<Big>` / `Result<Big, i32>` exports the
# instance's record: it used to decode as an EMPTY struct in the consumer (wrong
# size for the by-value return) and could not be matched, guarded or named.
# A method call on the un-unwrapped Option says to unwrap it.
mkdir -p optmod
cat > optmod/opt.sic <<'EOF'
module opt;
namespace gen {
    struct Big { i64 a; i64 b; i64 c; i64 sum(struct Big *self) { return self->a + self->b + self->c; } };
    Option<Big> make(i64 x) { if (x < 0) return None; Big b; b.a = x; b.b = x * 2; b.c = x * 3; return Some(b); }
    Result<Big, i32> parse(i64 x) { if (x == 0) return Err(7); Big b; b.a = x; b.b = 0; b.c = 0; return Ok(b); }
}
EOF
cat > optuse.sic <<'EOF'
import opt;
int main() {
    i64 t = 0;
    match (opt::gen::make(5)) { Some(b): t += b.sum(); None: return 1; }       // 30
    auto b2 = opt::gen::make(1) else return 2;                                  // 6
    t += b2.sum();
    Option<opt::gen::Big> o = opt::gen::make(-1);
    match (o) { Some(b): return 3; None: t += 0; }
    match (opt::gen::parse(6)) { Ok(b): t += b.a; Err(e): return 4; }           // 6
    match (opt::gen::parse(0)) { Ok(b): return 5; Err(e): t += e - 7; }         // 0
    return (int)t;                                                              // 42
}
EOF
if "$SIC" --emit-module optmod 2>err && grep -q "^tagenum Option<s_gen__Big> " optmod/module_opt.smod \
   && grep -q "^tagenum Result<s_gen__Big,i32> " optmod/module_opt.smod; then
    for mode in "" "-static"; do
        if "$SIC" $mode optuse.sic -Ioptmod -o optuse 2>err; then
            ./optuse; got=$?
            [ "$got" -eq 42 ] && ok "module-generic-enums$mode" || bad "module-generic-enums$mode" "expected 42, got $got"
        else
            bad "module-generic-enums$mode" "compile/link failed: $(cat err)"
        fi
    done
    printf 'import opt;\nint main() { auto g = opt::gen::make(1); return (int)g.sum(); }\n' > optbad.sic
    "$SIC" optbad.sic -Ioptmod -o optbad 2>err && bad "module-generic-enum-hint" "compiled" \
        || { grep -q "'Option<gen::Big>' has no field or method 'sum'; the value is an enum — unwrap it first" err \
             && ok "module-generic-enum-hint" || bad "module-generic-enum-hint" "wrong error: $(cat err)"; }
else
    bad "module-generic-enums" "module build / manifest failed: $(cat err)"
fi

# ── By-value module types must be fully described ───────────────────────────
# A struct with array fields (std::random::ChaCha12) had no manifest record: the
# consumer decoded it as empty and a by-value return overran its buffer. Arrays
# are now `[N]elem`; a type still not describable (an anonymous union member)
# makes its function omitted with a note instead of exported with a bad layout.
mkdir -p arrmod
cat > arrmod/arr.sic <<'EOF'
module arr;
namespace a {
    struct Blk { u32 key[8]; u64 n; u32 block[16]; };
    Option<Blk> make(u32 seed) {
        Blk b;
        for (int i = 0; i < 8; i++) b.key[i] = seed + i;
        for (int i = 0; i < 16; i++) b.block[i] = seed * 2 + i;
        b.n = 99;
        return Some(b);
    }
    struct Odd { int tag; union { int i; float f; } u; };
    Odd odd() { Odd o; o.tag = 1; o.u.i = 2; return o; }
}
EOF
cat > arruse.sic <<'EOF'
import arr;
int main() {
    auto b = arr::a::make(10) else return 1;
    u64 s = b.n;                                  // 99
    for (int i = 0; i < 8; i++) s += b.key[i];    // 10..17 = 108
    s += b.block[15];                             // 20 + 15 = 35
    return (int)(s - 200);                        // 42
}
EOF
if "$SIC" --emit-module arrmod 2>err && grep -q "^struct a__Blk key:\[8\]u32 " arrmod/module_arr.smod; then
    grep -q "export 'a__odd' passes or returns a type the manifest cannot describe" err \
        && ! grep -q "^fn a__odd " arrmod/module_arr.smod \
        && ok "module-undescribable-omitted" || bad "module-undescribable-omitted" "$(cat err)"
    for mode in "" "-static"; do
        if "$SIC" $mode arruse.sic -Iarrmod -o arruse 2>err; then
            ./arruse; got=$?
            [ "$got" -eq 42 ] && ok "module-array-fields$mode" || bad "module-array-fields$mode" "expected 42, got $got"
        else
            bad "module-array-fields$mode" "compile/link failed: $(cat err)"
        fi
    done
else
    bad "module-array-fields" "module build / manifest failed: $(cat err)"
fi

# ── Layout attributes in records ─────────────────────────────────────────────
# packed / aligned(N) / member aligned / bit-field widths were not in the
# struct record: the importer laid `Pk` out naturally (24 bytes, not 11) and
# read every field after the first at the wrong offset.
mkdir -p laymod
cat > laymod/lay.sic <<'EOF'
module lay;
struct Pk { u16 s; u64 a; u8 c; } __attribute__((packed));
struct Al { u8 c; u32 x __attribute__((aligned(8))); } __attribute__((aligned(16)));
struct Bf { u32 a : 3; u32 b : 30; u8 c; } __attribute__((packed));
Pk pk() { Pk p; p.s = 1; p.a = 30; p.c = 2; return p; }
Al al() { Al a; a.c = 3; a.x = 4; return a; }
Bf bf() { Bf b; b.a = 1; b.b = 0x2aaaaaaa; b.c = 1; return b; }
EOF
cat > layuse.sic <<'EOF'
import lay;
int main() {
    auto p = lay::pk();
    auto a = lay::al();
    auto b = lay::bf();
    if (sizeof(p) != 11 || sizeof(a) != 16 || sizeof(b) != 6) return 1;
    if (b.b != 0x2aaaaaaa) return 2;
    return (int)(p.s + p.a + p.c + a.c + a.x + b.a + b.c);   // 42
}
EOF
if "$SIC" --emit-module laymod 2>err && grep -q "^struct Pk .* @packed" laymod/module_lay.smod; then
    if "$SIC" layuse.sic -Ilaymod -o layuse 2>err; then
        ./layuse; got=$?
        [ "$got" -eq 42 ] && ok "module-layout-attributes" || bad "module-layout-attributes" "expected 42, got $got"
    else
        bad "module-layout-attributes" "compile/link failed: $(cat err)"
    fi
else
    bad "module-layout-attributes" "module build / manifest failed: $(cat err) $(cat laymod/module_lay.smod 2>/dev/null)"
fi

# ── Namespaced module variables (`mod::ns::var`) ────────────────────────────
# `std::math::pi` was "no exported symbol": only `mod::var` resolved, and its
# type was not inferred (a variadic/format argument saw an int).
mkdir -p nsvmod
cat > nsvmod/nsv.sic <<'EOF'
module nsv;
namespace k {
    const f64 half = 0.5;
    int count = 40;
}
EOF
cat > nsvuse.sic <<'EOF'
import nsv;
f64 twice(f64 x) { return x * 2.0; }
int main() {
    auto h = nsv::k::half;                  // inferred f64
    if (twice(h) != 1.0) return 1;
    return nsv::k::count + (int)(nsv::k::half * 4.0);   // 40 + 2
}
EOF
if "$SIC" --emit-module nsvmod 2>err && "$SIC" nsvuse.sic -Insvmod -o nsvuse 2>err; then
    ./nsvuse; got=$?
    [ "$got" -eq 42 ] && ok "module-namespaced-var" || bad "module-namespaced-var" "expected 42, got $got"
else
    bad "module-namespaced-var" "build failed: $(cat err)"
fi

# ── Containers are released in a module consumer ────────────────────────────
# A consumer whose container runtime lives in the module's library looked up
# __sic_list_free without declaring it; where nothing had declared it yet, the
# scope-exit release was silently dropped (a list unwrapped from a module's
# Option<list>, and the `.values` projection of a range-for, leaked).
mkdir -p lkmod
cat > lkmod/lk.sic <<'EOF'
module lk;
Option<list<int>> nums(int n) { list<int> l; for (int i = 0; i < n; i++) l.add(i); return Option::Some(l); }
EOF
cat > lkuse.sic <<'EOF'
import lk;
#include <malloc.h>
int sum(int n) {
    auto l = lk::nums(n) else return -1;
    int s = 0;
    for (int v : l.values) s += v;
    return s;
}
int main() {
    for (int i = 0; i < 10; i++) sum(8);
    usize before = mallinfo2().uordblks;
    int t = 0;
    for (int i = 0; i < 2000; i++) t += sum(8);
    usize after = mallinfo2().uordblks;
    if (t != 2000 * 28) return 2;
    return after - before < 4096 ? 42 : 1;
}
EOF
if "$SIC" --emit-module lkmod 2>err && "$SIC" lkuse.sic -Ilkmod -o lkuse 2>err; then
    ./lkuse; got=$?
    [ "$got" -eq 42 ] && ok "module-consumer-container-release" \
        || bad "module-consumer-container-release" "expected 42 (no leak), got $got"
else
    bad "module-consumer-container-release" "build failed: $(cat err)"
fi

# ── Producer identification (.comment) ──────────────────────────────────────
# Every object records which preprocessor built it; the linker keeps the
# strings (merged) in the executable — `readelf -p .comment`.
if command -v readelf >/dev/null 2>&1; then
    printf 'int pa(void){return 41;}\n' > pa.c
    printf 'int pa(void);\nint main(void){return pa()+1;}\n' > pb.c
    if SIC_CPP=cpp "$SIC" -c pa.c -o pa.o 2>err && "$SIC" -c pb.c -o pb.o 2>>err && "$CC" pa.o pb.o -o pab 2>>err; then
        want_pp="$(basename "$("$SIC" -print-prog-name=cpp)")"
        cmt="$(readelf -p .comment pab 2>/dev/null)"
        echo "$cmt" | grep -q "sic .* (preprocessor: cpp, backend: " \
            && echo "$cmt" | grep -q "sic .* (preprocessor: $want_pp, backend: ${SIC_BACKEND:-$("$SIC" -print-backends | head -1)})" \
            && ok "comment-producer" || bad "comment-producer" "got:\n$cmt"
    else
        bad "comment-producer" "build failed: $(cat err)"
    fi
fi

# ── -g, -g0: the last one wins, as GCC's ─────────────────────────────────────
if command -v readelf >/dev/null 2>&1; then
    printf 'int dg(void){return 1;}\n' > dg.c
    dbg() { "$SIC" "$@" -c dg.c -o dg.o 2>err && readelf -S dg.o | grep -q debug_info && echo yes || echo no; }
    got="$(dbg -g) $(dbg -g0) $(dbg -g -g0) $(dbg -g0 -g) $(dbg -gdwarf-4) $(dbg -gz)"
    [ "$got" = "yes no no yes yes no" ] && ok "debug-flag-g0" || bad "debug-flag-g0" "got: $got (want: yes no no yes yes no)"
fi

# ── No sic <-> sic-cpp recursion ─────────────────────────────────────────────
# Builds often set CC=sic. sic-cpp must not pick sic as its host compiler, and
# even when forced to (SIC_HOST_CC=sic), the nested sic must not start sic-cpp
# again (that was an unbounded process fork). A counting `sic` wrapper on PATH.
mkdir -p recur_bin
printf '#!/bin/sh\necho x >> "%s/recur.log"\nexec "%s" "$@"\n' "$PWD" "$SIC" > recur_bin/sic
chmod +x recur_bin/sic
printf '#include <stdio.h>\nint main(void){puts("ok");return 0;}\n' > recur.c
: > recur.log
if PATH="$PWD/recur_bin:$PATH" CC=sic timeout 60 sic recur.c -o recur 2>err && [ "$(./recur)" = ok ]; then
    n=$(wc -l < recur.log)
    [ "$n" -eq 1 ] && ok "cc-sic-no-recursion" || bad "cc-sic-no-recursion" "sic ran $n times"
else
    bad "cc-sic-no-recursion" "build failed or timed out: $(cat err)"
fi
# sic-cpp run standalone asks sic for its info (`sic -print-cpp-info`), once,
# and queries no other compiler.
SICCPP="$("$SIC" -print-prog-name=cpp)"
if [ "$(basename "$SICCPP")" = sic-cpp ]; then
    : > recur.log
    PATH="$PWD/recur_bin:$PATH" timeout 60 "$SICCPP" -P recur.c > /dev/null 2>err
    n=$(wc -l < recur.log)
    [ "$n" -eq 1 ] && ok "standalone-sic-cpp-asks-sic-once" || bad "standalone-sic-cpp-asks-sic-once" "sic ran $n times: $(cat err)"
    # SIC_RECURSION without SIC_CPP_INFO: sic-cpp refuses to start sic.
    if SIC_RECURSION=1 timeout 60 "$SICCPP" -P recur.c > /dev/null 2>err; then
        bad "sic-cpp-recursion-bailout" "sic-cpp ran"
    else
        grep -q "SIC_RECURSION" err && ok "sic-cpp-recursion-bailout" || bad "sic-cpp-recursion-bailout" "$(cat err)"
    fi
fi
# `__has_*` answers come from sic: what it supports, `__x__` spellings included
# (glibc: `__has_extension(__attribute_deprecated_with_message__)`), and 0 for
# what it lacks (C23 `[[...]]`, `__builtin_eh_return`).
if [ "$(basename "$SICCPP")" = sic-cpp ]; then
    printf '%s\n' '#if __has_extension(__attribute_deprecated_with_message__) && __has_extension(c_generic_selections)' \
        'ok1' '#endif' '#if __has_attribute(__noreturn__) && __has_attribute(gnu::cold) && __has_builtin(__builtin_clzll)' \
        'ok2' '#endif' '#if !__has_c_attribute(nodiscard) && !__has_builtin(__builtin_eh_return) && !__has_attribute(destructor)' \
        'ok3' '#endif' > has.c
    [ "$("$SICCPP" -P has.c | tr -d '\n ')" = ok1ok2ok3 ] \
        && ok "has-answers-from-sic" || bad "has-answers-from-sic" "got: $("$SICCPP" -P has.c | tr '\n' ' ')"
fi
# SIC_RECURSION: sic refuses to start a preprocessor, but still answers the query.
if SIC_RECURSION=1 "$SIC" -c recur.c -o recur_x.o 2>err; then
    bad "sic-recursion-bailout" "sic preprocessed"
else
    grep -q "SIC_RECURSION" err && ok "sic-recursion-bailout" || bad "sic-recursion-bailout" "$(cat err)"
fi
SIC_RECURSION=1 "$SIC" -print-cpp-info | grep -q "^has builtin" \
    && ok "print-cpp-info" || bad "print-cpp-info" "no info"

# ── Default arguments across modules (sic.md §"Default parameters") ──────────
# A module exports functions with default parameters; the consumer fills omitted
# defaults from the manifest, including keyword-only defaults before a va sink.
mkdir -p defmod_dir
cat > defmod_dir/defmod.sic <<'EOF'
module defmod;
int addk(int a, int b = 5) { return a + b; }
int pick(int base = 7, va_array parts) { return base + (i32)parts.length; }
EOF
if "$SIC" --emit-module defmod_dir >/dev/null 2>derr && [ -f defmod_dir/module_defmod.smod ]; then
    ok "defmod-build"
else
    bad "defmod-build" "emit-module failed: $(cat derr 2>/dev/null)"
fi
grep -q "^default addk a:- b:5" defmod_dir/module_defmod.smod && ok "defmod-manifest" \
    || bad "defmod-manifest" "manifest missing default line:\n$(grep '^default' defmod_dir/module_defmod.smod 2>/dev/null)"
cat > defuser.sic <<'EOF'
import defmod;
int main() {
    if (defmod::addk(2, 4) != 6) return 1;          // explicit
    if (defmod::addk(2) != 7) return 2;             // b defaults to 5 (cross-module)
    if (defmod::pick() != 7) return 3;              // base default, no parts
    if (defmod::pick(base = 20) != 20) return 4;    // keyword-only base
    if (defmod::pick(1, 2, 3) != 10) return 5;      // base default (7) + 3 va parts
    if (defmod::pick(base = 20, 1, 2) != 22) return 6;
    return 42;
}
EOF
if "$SIC" -x sic -Idefmod_dir defuser.sic -o defuser 2>derr; then
    ./defuser; dg=$?
    [ "$dg" -eq 42 ] && ok "defmod-defaults" || bad "defmod-defaults" "expected 42, got $dg"
else
    bad "defmod-defaults" "compile/link failed: $(cat derr)"
fi

# ── Generic functions across modules (sic.md §"Generics") ────────────────────
# A module exports generic function templates; the consumer re-instantiates them
# locally (inference and turbofish), with no imported symbol.
cat > gmath.sic <<'EOF'
module gmath;
T gadd<T>(T a, T b) { return a + b; }
T gmax<T>(T a, T b) { return a > b ? a : b; }
EOF
cat > gapp.sic <<'EOF'
import gmath::*;                          // bring the module's generics in globally
int main() {
    int s = gadd(3, 4);                  // inferred T=int -> 7
    int m = gmax(9, 2);                  // -> 9
    int d = (int)gadd<double>(1, 2);     // turbofish across module -> 3
    return s + m + d - 19;               // 7+9+3-19 = 0
}
EOF
if "$SIC" -c gmath.sic -o gmath.o 2>err; then
    grep -q "genericfn" module_gmath.smod \
        && ok "generic-manifest" || bad "generic-manifest" "no genericfn record:\n$(cat module_gmath.smod)"
    if "$SIC" gapp.sic gmath.o -I. -o gapp 2>err; then
        ./gapp; got=$?
        [ "$got" -eq 0 ] && ok "generic-import-run" || bad "generic-import-run" "expected 0, got $got"
    else
        bad "generic-import-run" "consumer compile/link failed: $(cat err)"
    fi
else
    bad "generic-manifest" "module compile failed: $(cat err)"
fi

# ── std::Print with named arguments → `{name}` placeholders (va_dict) ─────────
cat > kwuser.sic <<'EOF'
import std;
int main() {
    std::Print("{name}={val}\n", val = 42, name = "answer");
    std::Println("mix {} and {k}", 7, k = "named");
    std::Println("{else}", else = "keyword-name");   // keyword as an arg name
    return 0;
}
EOF
if "$SIC" kwuser.sic -I. -o kwuser 2>err; then
    out="$(./kwuser)"
    want="answer=42
mix 7 and named
keyword-name"
    if [ "$out" = "$want" ]; then ok "std-named-args"; else bad "std-named-args" "got:\n$out"; fi
else
    bad "std-named-args" "compile/link failed: $(cat err)"
fi

# ── std::buffer::SetCapacity / SetSize: size <= capacity is kept ─────────────
# Grow = capacity then size; shrink = size then capacity. A size above the
# capacity or a capacity below the size fails and leaves the buffer unchanged.
cat > bufresize.sic <<'EOF'
import std;
int main()
{
    std::buffer::Buffer *b = std::buffer::Create(4);
    int r = 0;
    b->data[0] = 'a'; b->data[1] = 'b';
    if (!std::buffer::SetSize(b, 2)) r |= 1;
    if (std::buffer::SetSize(b, 5)) r |= 2;            // size > capacity
    if (!std::buffer::SetCapacity(b, 16)) r |= 4;      // grow
    if (b->capacity != 16 || b->size != 2) r |= 8;
    if (b->data[0] != 'a' || b->data[1] != 'b' || b->data[15] != 0) r |= 16;
    if (!std::buffer::SetSize(b, 10)) r |= 32;
    if (std::buffer::SetCapacity(b, 9)) r |= 64;       // capacity < size
    if (b->capacity != 16) r |= 128;
    if (!std::buffer::SetSize(b, 1)) r |= 256;
    if (!std::buffer::SetCapacity(b, 1)) r |= 512;     // shrink
    if (b->capacity != 1 || b->data[0] != 'a') r |= 1024;
    if (!std::buffer::SetSize(b, 0) || !std::buffer::SetCapacity(b, 0)) r |= 2048;
    if (!std::buffer::SetCapacity(b, 3) || b->data[2] != 0) r |= 4096;
    if (std::buffer::SetSize(NULL, 0) || std::buffer::SetCapacity(NULL, 0)) r |= 8192;
    std::Println("{}", r);
    del b;
    return r;
}
EOF
if "$SIC" bufresize.sic -I. -o bufresize 2>err; then
    out="$(./bufresize)"
    [ "$out" = "0" ] && ok "std-buffer-resize" || bad "std-buffer-resize" "failed checks mask: $out"
else
    bad "std-buffer-resize" "compile/link failed: $(cat err)"
fi

# ── std::Fmt format specs: {[arg][:[[fill]align][+][#][0][width][.prec][type]]} ─
cat > fmtspec.sic <<'EOF'
import std;
int main() {
    string who = "World";
    bigint big = 42;
    fixed half = 0.5;
    i8 m1 = -1;
    i32 neg = -42;
    u16 u = 255;
    f64 pi = 3.14159265;
    std::Println("Hello {}! {} {} {} {}", who, big, half, true, false);
    std::Println("{{}} {} }} {{x", 1);
    std::Println("[{:5}] [{:<5}] [{:>5}] [{:^5}] [{:*^6}]", 42, 42, 42, 42, 42);
    std::Println("[{:5}] [{:>5}] [{:^7}] [{:.2}] [{:-<8.3}]", "ab", "ab", "ab", "abcdef", "abcdef");
    std::Println("[{:x}] [{:X}] [{:#x}] [{:b}] [{:#o}] [{:#010x}]", 255, 255, 255, 5, 8, 255);
    std::Println("[{:x}] [{:x}] [{:b}] [{}] [{:+}] [{:+}]", m1, neg, m1, neg, 7, neg);
    std::Println("[{:05}] [{:+06}] [{:08.3}] [{:.3}] [{:e}] [{:.2e}] [{}]", neg, 42, pi, pi, pi, pi, pi);
    std::Println("[{1}] [{0}] [{}] [{1:>4}]", "a", "b");
    std::Println("[{name:>6}] [{n:#x}]", name = "nm", n = 255);
    std::Println("[{:→>5}] [{:5}] [{:.1}]", 1, "äö", "äö");
    std::Println("[{}] [{:x}] [{:08}]", u, u, big);
    std::Println("{ unmatched");
    std::Println("missing [{}] [{5}]", 1);
    std::Println("[{:.0}] [{:10.4}] [{:<10.4}|]", 2.5, -pi, pi);
    string s = std::Fmt("{:.300}", 1.0);
    std::Println("{}", s.size);
    return 0;
}
EOF
if "$SIC" fmtspec.sic -I. -o fmtspec 2>err; then
    out="$(./fmtspec)"
    want="$(cat <<'EOW'
Hello World! 42 0.500000000000000000 true false
{} 1 } {x
[   42] [42   ] [   42] [ 42  ] [**42**]
[ab   ] [   ab] [  ab   ] [ab] [abc-----]
[ff] [FF] [0xff] [101] [0o10] [0x000000ff]
[ff] [ffffffd6] [11111111] [-42] [+7] [-42]
[-0042] [+00042] [0003.142] [3.142] [3.141593e+00] [3.14e+00] [3.14159]
[b] [a] [a] [   b]
[    nm] [0xff]
[→→→→1] [äö   ] [ä]
[255] [ff] [00000042]
{ unmatched
missing [1] []
[2] [   -3.1416] [3.1416    |]
302
EOW
)"
    if [ "$out" = "$want" ]; then ok "std-fmt-spec"; else bad "std-fmt-spec" "got:\n$out"; fi
else
    bad "std-fmt-spec" "compile/link failed: $(cat err)"
fi

# ── std::Print/Println: all bytes written (short writes retried); -1 on error ─
cat > printbig.sic <<'EOF'
import std;
int main() {
    string big = "";
    for (int i = 0; i < 20000; i++) big = big + "0123456789";
    if (std::Println("{}", big) != 0) return 1;
    return 0;
}
EOF
cat > printclosed.sic <<'EOF'
import std;
int main() { return std::Println("x") == -1 ? 42 : 1; }
EOF
if "$SIC" printbig.sic -I. -o printbig 2>err && "$SIC" printclosed.sic -I. -o printclosed 2>>err; then
    ./printbig > big.out; rc=$?
    ./printclosed >&-; crc=$?
    sz=$(wc -c < big.out)
    if [ "$rc" -eq 0 ] && [ "$sz" -eq 200001 ] && [ "$crc" -eq 42 ]; then ok "std-print-write"
    else bad "std-print-write" "rc=$rc size=$sz closed-rc=$crc"; fi
else
    bad "std-print-write" "compile/link failed: $(cat err)"
fi

# ── A module's payload-less enum is usable as a type in a consumer ───────────
# (`mm::ns::Mode m`, `mm::Top t`): it was "unknown type" — only its variants
# were imported, not the type name.
mkdir -p enumty
cat > enumty/m.sic <<'EOF'
module enumty;
namespace ns { enum Mode { A, B, C }; int Val(Mode m) { return m == Mode::C ? 7 : 1; } }
enum Top { X, Y };
int TopVal(Top t) { return t == Top::Y ? 5 : 0; }
EOF
cat > enumtyuser.sic <<'EOF'
import enumty;
static int f(enumty::ns::Mode m) { return enumty::ns::Val(m); }
int main() {
    enumty::Top t = enumty::Top::Y;
    enumty::ns::Mode m = enumty::ns::Mode::C;
    return f(m) * 5 + enumty::TopVal(t);      // 7 * 5 + 5
}
EOF
if "$SIC" --emit-module enumty 2>err && "$SIC" enumtyuser.sic -Ienumty -o enumtyuser 2>err; then
    ./enumtyuser; got=$?
    [ "$got" -eq 40 ] && ok "enum-type-import" || bad "enum-type-import" "expected 40, got $got"
else
    bad "enum-type-import" "compile failed: $(cat err)"
fi

# ── std::file: Write creates/truncates, Append, Seek, ReadAll, Eof, errno ────
# statuses (NotFound / IsDirectory / PermissionDenied), std streams never closed.
mkdir -p fileio
cat > fileio/ftest.sic <<'EOF'
import std;
#include <sys/stat.h>
#include <unistd.h>

static std::file::File *open_or_die(string name, std::file::OpenMode m) {
    match (std::file::Open(name, m)) {
        std::file::Status::Opened(f): return f;
        _: return NULL;
    }
}

int main() {
    int r = 0;
    // Write creates + truncates
    std::file::File *w = open_or_die("t.txt", std::file::OpenMode::Write);
    if (!w) return 1;
    match (std::file::WriteString(w, "hello world\n")) {
        std::file::Status::Wrote(n): if (n != 12) r |= 2;
        _: r |= 2;
    }
    std::file::Close(w);
    // Append keeps content and writes at the end
    std::file::File *a = open_or_die("t.txt", std::file::OpenMode::Append);
    if (!a) return 3;
    std::file::WriteString(a, "more\n");
    std::file::Close(a);
    // Read: Size, partial read, Eof, Seek, ReadAll
    std::file::File *f = open_or_die("t.txt", std::file::OpenMode::Read);
    if (!f) return 4;
    match (std::file::Size(f)) {
        std::file::Status::Size(n): if (n != 17) r |= 8;
        _: r |= 8;
    }
    std::buffer::Buffer *buf = std::buffer::Create(5);
    match (std::file::Read(f, 100, buf)) {
        std::file::Status::Read(n): if (n != 5 || std::buffer::Value(buf) != "hello") r |= 16;
        _: r |= 16;
    }
    if (std::file::Eof(f)) r |= 32;
    if (std::file::Seek(f, 12) != std::file::Status::Success) r |= 64;
    std::file::Read(f, 5, buf);
    if (std::buffer::Value(buf) != "more\n") r |= 128;
    std::file::Read(f, 5, buf);
    if (!std::file::Eof(f) || buf->size != 0) r |= 256;
    std::file::Seek(f, 0);
    match (std::file::ReadAll(f, buf)) {
        std::file::Status::Read(n): if (n != 17 || std::buffer::Value(buf) != "hello world\nmore\n") r |= 512;
        _: r |= 512;
    }
    if (!std::file::Eof(f)) r |= 1024;
    // Writing a read-only file fails; reading it again works
    std::file::Status ws = std::file::Write(f, buf);
    if (ws == std::file::Status::Wrote) r |= 2048;
    std::file::Close(f);
    // Errors
    std::file::Status nf = std::file::Open("missing.txt", std::file::OpenMode::Read);
    if (nf != std::file::Status::NotFound) r |= 4096;
    std::file::Status d = std::file::Open(".", std::file::OpenMode::Write);
    if (d != std::file::Status::IsDirectory) r |= 8192;
    // No permission (skipped when running as root)
    std::file::File *ro = open_or_die("ro.txt", std::file::OpenMode::Write);
    if (!ro) return 5;
    std::file::Close(ro);
    chmod("ro.txt", 0);
    std::file::Status pd = std::file::Open("ro.txt", std::file::OpenMode::Read);
    if (geteuid() != 0 && pd != std::file::Status::PermissionDenied) r |= 65536;
    chmod("ro.txt", 0644);
    // Standard streams: Close leaves them open
    if (std::file::Close(std::file::Stdout()) != std::file::Status::Success) r |= 16384;
    std::file::WriteString(std::file::Stdout(), "still open\n");
    if (std::file::Seek(std::file::Stdin(), 3) != std::file::Status::InvalidOffset) r |= 32768;
    std::Println("status {}", nf.str);
    del buf;
    std::Println("r={}", r);
    return r;
}
EOF
if (cd fileio && "$SIC" ftest.sic -I.. -o ftest 2>../err); then
    out="$(cd fileio && ./ftest)"; rc=$?
    want="still open
status file::Status::NotFound
r=0"
    if [ "$rc" -eq 0 ] && [ "$out" = "$want" ]; then ok "std-file-io"
    else bad "std-file-io" "rc=$rc got:\n$out"; fi
else
    bad "std-file-io" "compile/link failed: $(cat err)"
fi

# ── An error raised without a location ("unknown type") gets the location of
# the statement / declaration being lowered (it printed a bare `error: …`).
printf 'int main() {\n    int a = 1;\n    nope::T x;\n    return a;\n}\n' > loc_stmt.sic
printf 'static int f(nope::T m) { return 1; }\nint main() { return 0; }\n' > loc_param.sic
printf 'int main() {\n    return 0;\n}\nnope::T g;\n' > loc_global.sic
printf 'struct S { int a;\n    nope::T b; };\nint main() { return 0; }\n' > loc_field.sic
printf 'import std;\nint main() {\n    if (1) {\n        std::file::Nope f;\n    }\n    return 0;\n}\n' > loc_module.sic
for c in "loc_stmt:3:5" "loc_param:1:1" "loc_global:4:1" "loc_field:1:1" "loc_module:4:9"; do
    f="${c%%:*}"; at="${c#*:}"
    if "$SIC" $f.sic -I. -o $f 2>err; then
        bad "error-location-$f" "expected an error, but it compiled"
    elif grep -q "^$f.sic:$at: error: unknown type" err; then
        ok "error-location-$f"
    else
        bad "error-location-$f" "wrong location (want $f.sic:$at): $(cat err)"
    fi
done

# ── std::file::ReadLine: lines of any length, last line without '\\n', Read(0)
# at the end; Read/ReadAll/Write after it continue from the logical position.
mkdir -p readline
cat > readline/rl.sic <<'EOF'
import std;

static std::file::File *open_or_die(string name, std::file::OpenMode m) {
    match (std::file::Open(name, m)) {
        std::file::Status::Opened(f): return f;
        _: return NULL;
    }
}

static u64 line(std::file::File *f, std::buffer::Buffer *b) {
    match (std::file::ReadLine(f, b)) {
        std::file::Status::Read(n): return n;
        _: return 999999;
    }
}

int main() {
    int r = 0;
    std::file::File *w = open_or_die("lines.txt", std::file::OpenMode::Write);
    if (!w) return 1;
    string longl = "";
    for (int i = 0; i < 1000; i++) longl = longl + "0123456789";   // 10000 bytes
    std::file::WriteString(w, "first\n\nthird line\n" + longl + "\nlast");
    std::file::Close(w);

    std::file::File *f = open_or_die("lines.txt", std::file::OpenMode::Read);
    if (!f) return 2;
    std::buffer::Buffer *b = std::buffer::Create(4);
    if (line(f, b) != 6 || std::buffer::Value(b) != "first\n") r |= 1;
    if (line(f, b) != 1 || std::buffer::Value(b) != "\n") r |= 2;
    if (line(f, b) != 11 || std::buffer::Value(b) != "third line\n") r |= 4;
    if (line(f, b) != 10001 || std::buffer::Value(b) != longl + "\n") r |= 8;
    if (std::file::Eof(f)) r |= 16;
    if (line(f, b) != 4 || std::buffer::Value(b) != "last") r |= 32;
    if (!std::file::Eof(f)) r |= 64;
    if (line(f, b) != 0 || b->size != 0) r |= 128;
    // Seek back; ReadLine then Read continue from the logical position
    std::file::Seek(f, 0);
    line(f, b);                                        // "first\n"
    std::buffer::Buffer *c = std::buffer::Create(3);
    std::file::Read(f, 3, c);
    if (std::buffer::Value(c) != "\nth") r |= 256;
    if (line(f, b) != 9 || std::buffer::Value(b) != "ird line\n") r |= 512;
    // ReadAll after ReadLine gets the rest
    match (std::file::ReadAll(f, c)) {
        std::file::Status::Read(n): if (n != 10005 || std::buffer::Value(c) != longl + "\nlast") r |= 1024;
        _: r |= 1024;
    }
    std::file::Close(f);
    // RW: a write after ReadLine lands at the logical position
    std::file::File *rw = open_or_die("lines.txt", std::file::OpenMode::RW);
    line(rw, b);                                       // "first\n"
    std::file::WriteString(rw, "X");
    std::file::Seek(rw, 0);
    line(rw, b); line(rw, b);
    if (std::buffer::Value(b) != "Xthird line\n") r |= 2048;   // "X" replaced the empty line's '\n'
    std::file::Close(rw);
    // stdin through a pipe
    u64 total = 0;
    int count = 0;
    while (true) {
        u64 n = line(std::file::Stdin(), b);
        if (n == 0 || n == 999999) break;
        total += n;
        count++;
    }
    std::Println("stdin {} lines {} bytes", count, total);
    del b;
    del c;
    std::Println("r={}", r);
    return r;
}
EOF
if (cd readline && "$SIC" rl.sic -I.. -o rl 2>../err); then
    out="$(cd readline && printf 'a\nbb\nccc' | ./rl)"; rc=$?
    want="stdin 3 lines 8 bytes
r=0"
    if [ "$rc" -eq 0 ] && [ "$out" = "$want" ]; then ok "std-file-readline"
    else bad "std-file-readline" "rc=$rc got:\n$out"; fi
else
    bad "std-file-readline" "compile/link failed: $(cat err)"
fi

# ── The sic driver links libm as needed: a program calling sin() links without
# -lm, as with gcc (which folds sin(2)); a program not using it gets no libm.
cat > usesm.c <<'EOF'
#include <math.h>
int main(int argc, char **argv) { return (int)(sin(argc * 1.5) * 10.0); }   /* sin(1.5)*10 = 9 */
EOF
printf 'int main(void) { return 0; }\n' > nolibm.c
if "$SIC" usesm.c -o usesm 2>err && "$SIC" nolibm.c -o nolibm 2>>err && "$SIC" -static usesm.c -o usesm_s 2>>err; then
    ./usesm; a=$?; ./usesm_s; b=$?
    if [ "$a" -eq 9 ] && [ "$b" -eq 9 ] && ! ldd nolibm 2>/dev/null | grep -q libm; then ok "driver-libm"
    else bad "driver-libm" "rc=$a static-rc=$b, or libm linked when unused"; fi
else
    bad "driver-libm" "compile/link failed: $(cat err)"
fi

# ── art (async runtime module): cooperative coroutines (sic.md §"Async") ────
# Build art into its own module dir, then a consumer spawns two coroutines that
# interleave via yield — proving the executor lives entirely in the module.
ART_SRC="$ROOT/lib/art"
mkdir -p arun; cp "$ART_SRC"/*.sic arun/
if "$SIC" --emit-module arun 2>err && [ -f arun/module_art.smod ]; then
    ok "art-build"
else
    bad "art-build" "emit-module failed: $(cat err)"
fi
cat > coro.sic <<'EOF'
import art;
#include <stdio.h>
static int seq[16];
static int si = 0;
void ta(void *a) { for (int i = 0; i < 3; i++) { seq[si++] = 10 + i; art::yield_now(); } }
void tb(void *a) { for (int i = 0; i < 3; i++) { seq[si++] = 20 + i; art::yield_now(); } }
int main() {
    art::spawn(ta, 0);
    art::spawn(tb, 0);
    art::run();
    for (int i = 0; i < si; i++) printf("%d ", seq[i]);
    return 0;
}
EOF
if "$SIC" coro.sic arun/libart.a -Iarun -o coro 2>err; then
    out="$(./coro)"
    [ "$out" = "10 20 11 21 12 22 " ] && ok "art-coroutines" || bad "art-coroutines" "interleave wrong: [$out]"
else
    bad "art-coroutines" "compile/link failed: $(cat err)"
fi

# Async functions' tasks and art's coroutines share the program's scheduler:
# two tasks interleave at `art::yield_now()`, `art::sleep` wakes the shorter
# sleep first while both sleep at once, and a module's exported async function
# runs on the consumer's scheduler, dynamically and statically.
cat > atask.sic <<'EOF'
import art;
#include <stdio.h>
static int seq[16];
static int si = 0;
async int w(int id) { for (int i = 0; i < 3; i++) { seq[si++] = id + i; art::yield_now(); } return id; }
async int nap(int ms, int v) { art::sleep(ms); seq[si++] = v; return v; }
int main() {
    Task<int> a = w(10);
    Task<int> b = w(20);
    int s = await a + await b;
    Task<int> slow = nap(40, 1);
    Task<int> quick = nap(5, 2);
    s += await slow + await quick;
    for (int i = 0; i < si; i++) printf("%d ", seq[i]);
    printf("%d", s);
    return 0;
}
EOF
if "$SIC" atask.sic -Iarun -Larun -o atask 2>err; then
    out="$(./atask)"
    [ "$out" = "10 20 11 21 12 22 2 1 33" ] && ok "art-async-tasks" || bad "art-async-tasks" "order wrong: [$out]"
else
    bad "art-async-tasks" "compile/link failed: $(cat err)"
fi
mkdir -p amod
cat > amod/amod.sic <<'EOF'
module amod;
import art;
async string greet(string who, int ms) { art::sleep(ms); return "hi " + who; }
EOF
cat > amain.sic <<'EOF'
import amod;
#include <stdio.h>
int main() {
    Task<string> a = amod::greet("ann", 30);
    Task<string> b = amod::greet("bob", 5);
    string x = await a;
    string y = await b;
    printf("%s %s", x.ptr, y.ptr);
    return 0;
}
EOF
if "$SIC" --emit-module amod 2>err; then
    for link in dynamic static; do
        flag=""; [ "$link" = static ] && flag="-static"
        if "$SIC" $flag amain.sic -Iamod -Lamod -o amain 2>err; then
            out="$(./amain)"
            [ "$out" = "hi ann hi bob" ] && ok "async-module-$link" || bad "async-module-$link" "got [$out]"
        else
            bad "async-module-$link" "compile/link failed: $(cat err)"
        fi
    done
else
    bad "async-module" "emit-module failed: $(cat err)"
fi

# ── std::Buffer cross-module ctor/dtor (sic.md §"Memory safety") ─────────────
# A consumer's `del buf` must run the module's `~Buffer()` (freeing the data
# block), not just free the handle — the dtor symbol + association cross the
# module boundary via the manifest. Verified leak-free under valgrind if present.
cat > bufuser.sic <<'EOF'
import std;
int main() {
    auto buf = std::buffer::Create(256);
    if (!buf) return 1;
    del buf;                 // runs ~Buffer() from libstd → frees buf.data
    return 0;
}
EOF
if "$SIC" bufuser.sic -I. -o bufuser 2>err; then
    ./bufuser; rc=$?
    if [ "$rc" -ne 0 ]; then
        bad "std-buffer-dtor" "exit $rc"
    elif command -v valgrind >/dev/null 2>&1; then
        if valgrind -q --error-exitcode=99 --leak-check=full ./bufuser >/dev/null 2>&1; then
            ok "std-buffer-dtor"
        else
            bad "std-buffer-dtor" "valgrind found a leak/error (cross-module ~Buffer not run?)"
        fi
    else
        ok "std-buffer-dtor"
    fi
else
    bad "std-buffer-dtor" "compile/link failed: $(cat err)"
fi

# ── same-named structs in two modules don't collide (module-qualified ctor/dtor) ─
# Two modules each export `struct Widget { ~Widget() }`; a consumer importing both
# must link (distinct `ma_Widget__dtor` / `mb_Widget__dtor`) and `del` each via the
# right module's destructor.
mkdir -p cma cmb
cat > cma/a.sic <<'EOF'
module cma;
namespace A { struct Widget { int *p; ~Widget() { del p; } };
    Widget *make() { Widget *w = new Widget(); w->p = new int(4); return w; } }
EOF
cat > cmb/b.sic <<'EOF'
module cmb;
namespace B { struct Widget { int *q; ~Widget() { del q; } };
    Widget *make() { Widget *w = new Widget(); w->q = new int(8); return w; } }
EOF
if "$SIC" --emit-module cma 2>err && "$SIC" --emit-module cmb 2>err2; then
    cat > cwuser.sic <<'EOF'
import cma;
import cmb;
int main() { auto a = cma::A::make(); auto b = cmb::B::make(); del a; del b; return 0; }
EOF
    if "$SIC" cwuser.sic -Icma -Icmb -o cwuser 2>err; then
        ./cwuser; rc=$?
        if [ "$rc" -ne 0 ]; then
            bad "module-struct-name-collision" "exit $rc"
        elif command -v valgrind >/dev/null 2>&1; then
            valgrind -q --error-exitcode=99 --leak-check=full ./cwuser >/dev/null 2>&1 \
                && ok "module-struct-name-collision" \
                || bad "module-struct-name-collision" "valgrind leak/error"
        else
            ok "module-struct-name-collision"
        fi
    else
        bad "module-struct-name-collision" "consumer compile/link failed: $(cat err)"
    fi
else
    bad "module-struct-name-collision" "module build failed: $(cat err err2)"
fi

# ── a module that imports another module (chain loading) ─────────────────────
# `module extra; import std;` — building extra pulls in std; the manifest records
# `dep std` (not std's symbols). A consumer importing ONLY extra chain-loads std,
# so extra's std-using API works and `std::` is reachable transitively.
mkdir -p emod
cat > emod/extra.sic <<'EOF'
module extra;
import std;
namespace Extra {
    string greet(string name) { return std::Fmt("Hello, {}!", name); }
    int answer() { return 42; }
}
EOF
if "$SIC" --emit-module emod 2>err; then
    # extra's manifest must NOT re-export std's symbols, but must record `dep std`.
    if grep -q '^dep std' emod/module_extra.smod \
       && ! grep -qE '^(dtor|enum|tagenum) ' emod/module_extra.smod; then
        cat > exuser.sic <<'EOF'
import extra;                 // std NOT imported directly
#include <stdio.h>
int main() {
    string g = extra::Extra::greet("world");
    printf("%s|%d\n", g.ptr, extra::Extra::answer());
    auto buf = std::buffer::Create(64);   // std reachable via chain load
    del buf;
    return 0;
}
EOF
        if "$SIC" exuser.sic -Iemod -o exuser 2>err; then
            out="$(./exuser)"
            if [ "$out" = "Hello, world!|42" ]; then
                if command -v valgrind >/dev/null 2>&1; then
                    valgrind -q --error-exitcode=99 --leak-check=full ./exuser >/dev/null 2>&1 \
                        && ok "module-imports-module" \
                        || bad "module-imports-module" "valgrind leak/error"
                else
                    ok "module-imports-module"
                fi
            else
                bad "module-imports-module" "got: $out"
            fi
        else
            bad "module-imports-module" "consumer compile/link failed: $(cat err)"
        fi
    else
        bad "module-imports-module" "manifest not clean / missing 'dep std':\n$(cat emod/module_extra.smod)"
    fi
else
    bad "module-imports-module" "extra module build failed: $(cat err)"
fi

# ── A namespaced export named by its old, unqualified path ───────────────────
# Paths like `geo::Area` parse as enum variants, so a missing module member used
# to report "'geo' is not a tagged enum" (and, from type inference, with no
# location). It must name the module, the missing symbol, and the right path.
mkdir -p nsmod && cd nsmod
cat > geo.sic <<'EOF'
module geo;
namespace Shape { int Area(int w, int h) { return w * h; } }
EOF
cat > call.sic <<'EOF'
import geo;
int main() { return geo::Area(6, 7); }
EOF
cat > infer.sic <<'EOF'
import geo;
int main() { auto a = geo::Area(6, 7); return a; }
EOF
cat > guard.sic <<'EOF'
import geo;
int main() { auto a = geo::Area(6, 7) else return 1; return a; }
EOF
cat > good.sic <<'EOF'
import geo;
int main() { auto a = geo::Shape::Area(6, 7); return a; }
EOF
if "$SIC" -c geo.sic -o geo.o 2>err; then
    for c in call infer guard; do
        if "$SIC" $c.sic geo.o -I. -o $c 2>err; then
            bad "ns-missing-$c" "expected an error, but it compiled"
        elif grep -qF "module 'geo' has no exported symbol 'Area' (did you mean 'geo::Shape::Area'?)" err \
             && grep -q "^$c.sic:2:" err; then
            ok "ns-missing-$c"
        else
            bad "ns-missing-$c" "wrong error: $(cat err)"
        fi
    done
    if "$SIC" good.sic geo.o -I. -o good 2>err; then
        ./good; got=$?
        [ "$got" -eq 42 ] && ok "ns-qualified-call" || bad "ns-qualified-call" "expected 42, got $got"
    else
        bad "ns-qualified-call" "compile/link failed: $(cat err)"
    fi
else
    bad "ns-missing-call" "module build failed: $(cat err)"
fi
cd ..

# A module struct with managed fields (string, list) has an implicit member
# destructor, exported through the manifest: the consumer's scope exit, copy
# and reassignment release the fields (they leaked), with no double release.
mkdir -p mdtor && cd mdtor
cat > people.sic <<'EOF'
module people;
struct Person { string name; list<i32> scores; i32 age; };
Person make(string n, i32 age) { Person p; p.name = n + "!"; p.scores.add(age); p.age = age; return p; }
i32 total(Person *p) { i32 t = 0; for (i32 v : p->scores.values) t += v; return t; }
EOF
cat > app.sic <<'EOF'
import people;
#include <malloc.h>
i32 round() {
    people::Person a = people::make("ann", 30);
    people::Person b = a;
    b.name = "bob" + "?";
    people::Person c;
    c = people::make("cy", 5);
    return people::total(&a) + people::total(&c) + b.name.size + a.name.size;
}
int main() {
    if (round() != 43) return 1;
    usize before = mallinfo2().uordblks;
    for (i32 i = 0; i < 1000; i++) round();
    usize after = mallinfo2().uordblks;
    return after > before + 4096 ? 2 : 42;
}
EOF
if "$SIC" -c people.sic -o people.o 2>err && "$SIC" app.sic people.o -I. -o app 2>err; then
    ./app; got=$?
    [ "$got" -eq 42 ] && ok "module-member-dtor" || bad "module-member-dtor" "expected 42, got $got"
else
    bad "module-member-dtor" "compile/link failed: $(cat err)"
fi
cd ..

# A module's exported `tuple` parameter is dynamically typed (its callers are
# in other units): static tuples of any shape pass in, elements are checked.
mkdir -p tmod && cd tmod
cat > tm.sic <<'EOF'
module tm;
i32 first(tuple t) { i32 a = t[0]; return a; }
tuple pair(i32 a, string b) { return tuple(a, b); }
tuple<i32, i32> typed() { return tuple(20, 2); }
EOF
cat > app.sic <<'EOF'
import tm;
int main() {
    tuple p = tm::pair(10, "abcd");
    string s = p[1];
    tuple<i32, i32> q = tm::typed();
    return tm::first(tuple(5, "x")) + tm::first(p) + s.size + q[0] + q[1] + 1;
}
EOF
if "$SIC" -c tm.sic -o tm.o 2>err && "$SIC" app.sic tm.o -I. -o app 2>err; then
    ./app; got=$?
    [ "$got" -eq 42 ] && ok "module-dynamic-tuple" || bad "module-dynamic-tuple" "expected 42, got $got"
else
    bad "module-dynamic-tuple" "compile/link failed: $(cat err)"
fi
cd ..

# ── a folder module is optimized like any other unit: -O2 inlines a static helper
# (`--emit-module` lowered without running the IR passes, whatever -O said) ──
mkdir -p optmod/fast && cd optmod
cat > fast/fast.sic <<'EOF'
module fast;
static int helper(int x) { return x + 1; }
int outer(int x) { return helper(x) * 2; }
EOF
if "$SIC" -O2 --emit-module fast 2>err; then
    if objdump -d fast/libfast.a 2>/dev/null | grep -A12 '<fast_outer>:' | grep -q 'call'; then
        bad "module-optimized" "fast_outer still calls its helper at -O2"
    else
        ok "module-optimized"
    fi
else
    bad "module-optimized" "emit-module failed: $(cat err)"
fi
cd ..

# ── sic-cpp as a module: `sicpp::RunText` in a program that must outlive every error,
# run after run, with nothing carried over ──
mkdir -p cppmod/sicpp && cd cppmod
cp "$ROOT/sic-cpp/lib/sicpp.sic" sicpp/
printf 'int from_header;\n' > inc.h
printf '#include "self.h"\n' > self.h
cat > use.sic <<'EOF'
import std;
import sicpp;
extern char *getenv(char *name);

i32 bad = 0;
void check(bool c, i32 n) { if (!c) { std::Println("fail {}", n); bad = 1; } }

sicpp::Output run(string text)
{
    string info = getenv("SICPP_INFO");
    list<string> args;
    args.add("-P");
    return sicpp::RunText(args, info, text);
}

i32 main()
{
    sicpp::Output a = run("#define N 7\nint x = N;\n");
    check(a.status == 0 && a.text.contains("int x = 7;") && a.errors.size == 0, 1);

    // nothing carried over: no macro, and __COUNTER__ starts again
    sicpp::Output b = run("int y = N;\nint c = __COUNTER__;\nint d = __COUNTER__;\n");
    check(b.text.contains("int y = N;") && b.text.contains("int c = 0;") && b.text.contains("int d = 1;"), 2);
    sicpp::Output c = run("int c = __COUNTER__;\n");
    check(c.text.contains("int c = 0;"), 3);

    // includes, and what would be standard error comes back
    sicpp::Output d = run("#include \"inc.h\"\n#warning careful\n");
    check(d.status == 0 && d.text.contains("int from_header;") && d.errors.contains("careful"), 4);

    // every way a run fails returns to the caller, which goes on
    sicpp::Output e = run("int before;\n#include \"no_such.h\"\nint after;\n");
    check(e.status == 1 && e.errors.contains("no_such.h") && e.text.contains("int before;") && !e.text.contains("after"), 5);
    sicpp::Output f = run("#error stop here\n");
    check(f.status == 1 && f.errors.contains("stop here"), 6);
    sicpp::Output g = run("#pragma GCC error \"bad\"\nint z;\n");
    check(g.status == 1 && g.errors.contains("bad"), 7);
    sicpp::Output h = run("#include \"self.h\"\n");
    check(h.status == 1 && h.errors.size > 0, 8);

    // and the next run is clean
    sicpp::Output i = run("#define OK 1\nint ok = OK;\n");
    check(i.status == 0 && i.text.contains("int ok = 1;") && i.errors.size == 0, 9);

    // a bad command line
    string info = getenv("SICPP_INFO");
    list<string> args;
    args.add("-I");
    sicpp::Output j = sicpp::RunText(args, info, "");
    check(j.status == 1 && j.errors.contains("missing argument"), 10);

    for (i32 n = 0; n < 200; n++) {
        sicpp::Output r = run("#define A(x) x + x\nint v = A(1);\n");
        check(r.text.contains("int v = 1 + 1;"), 11);
    }
    return bad == 0 ? 42 : 1;
}
EOF
if "$SIC" -O2 --emit-module sicpp 2>err && "$SIC" use.sic -I sicpp -o use 2>err; then
    SICPP_INFO="$("$SIC" -print-cpp-info)" ./use > out 2>&1; got=$?
    [ "$got" -eq 42 ] && ok "sicpp-api" || bad "sicpp-api" "expected 42, got $got: $(tail -3 out)"
else
    bad "sicpp-api" "compile failed: $(tail -3 err)"
fi
cd ..

# ── a module as a Rust crate (--emit-crate): layout, ownership, and a string Rust no
# longer has that SIC keeps ──
if command -v cargo >/dev/null 2>&1; then
    mkdir -p crate/geom crate/app/src && cd crate
    cat > geom/geom.sic <<'EOF'
module geom;
struct point { i32 x; i32 y; string label; }
i32 add(i32 a, i32 b) { return a + b; }
string greet(string name) { return "hello " + name; }
point mk(i32 x, string l) { point p; p.x = x; p.y = x * 2; p.label = l; return p; }
i32 sum(point *p) { return p->x + p->y; }
list<i32> upto(i32 n) { list<i32> l; for (i32 i = 0; i < n; i++) l.add(i); return l; }
i32 total(list<i32> l) { i32 t = 0; for (i32 i = 0; i < l.length; i++) t += l[i]; return t; }
string first(list<string> l) { return l[0]; }
string keep_it = "";
void keep(string s) { keep_it = s; }
string kept() { return keep_it; }
i32 not_for_rust(any a) { return 1; }
struct buf { usize n; u32 *data; }
buf squares(u32 n) { buf b; b.n = n; b.data = new u32(n); for (u32 i = 0; i < n; i++) b.data[i] = i * i; return b; }
void Free(buf *b) { del b->data; b->data = NULL; }
EOF
    cat > app/Cargo.toml <<'EOF'
[package]
name = "app"
version = "0.1.0"
edition = "2021"
[dependencies]
geom = { path = "../geom/rust" }
[workspace]
EOF
    cat > app/src/main.rs <<'EOF'
use geom::*;
fn main() {
    assert_eq!(add(40, 2), 42);
    assert_eq!(greet("rust").to_str().unwrap(), "hello rust");
    let mut p = mk(7, "pt");
    assert_eq!((p.x, p.y, p.label.to_str().unwrap()), (7, 14, "pt"));
    assert_eq!(sum(&mut p), 21);
    let l = upto(5);
    assert_eq!((l.len(), l.get(3), l.get(9)), (5, Some(3), None));
    let mut t = SicList::<i32>::new();
    t.push(40);
    t.push(2);
    assert_eq!(total(&t), 42);
    let s: SicList<SicString> = ["x", "y"].into_iter().collect();
    assert_eq!(first(&s).to_str().unwrap(), "x");
    { let tmp = String::from("gone from rust"); keep(&tmp); }
    assert_eq!(kept().to_str().unwrap(), "gone from rust");
    let c = greet("twice");
    let d = c.clone();
    drop(c);
    assert_eq!(d.as_bytes(), b"hello twice");
    // A field pointing to integers is a raw pointer; `Free` is `free` in Rust.
    let mut b = squares(4);
    assert_eq!(unsafe { std::slice::from_raw_parts(b.data, b.n as usize) }, &[0, 1, 4, 9]);
    free(&mut b);
    assert!(b.data.is_null());
}
EOF
    if "$SIC" -O2 --emit-crate geom 2>err; then
        if grep -q "not_for_rust" geom/rust/src/bindings.rs && ! grep -q "pub fn not_for_rust" geom/rust/src/bindings.rs; then
            ok "crate-left-out"
        else
            bad "crate-left-out" "not_for_rust should be named as left out"
        fi
        if (cd app && CARGO_TARGET_DIR="$WORK/crate/target" cargo run --offline -q) >out 2>&1; then
            ok "crate-run"
        else
            bad "crate-run" "$(tail -5 out)"
        fi
    else
        bad "crate-run" "emit-crate failed: $(cat err)"
    fi
    cd ..
fi

# ── `noinline` holds in a folder module (the attribute was dropped when the files
# became one unit), on an exported function (renamed `<module>_g` first), in a
# namespace (`ns__g`) and on a struct method ──
mkdir -p noinl/ni && cd noinl
body='{ int s = 0; for (int i = 0; i < x; i++) s += i * x; return s; }'
printf 'module ni;\nstatic int g(int x) __attribute__((noinline));\n' > ni/ni.sic
printf 'static int g(int x) %s\n' "$body" >> ni/ni.sic
printf '__attribute__((noinline)) int pub(int x) %s\n' "$body" >> ni/ni.sic
printf 'namespace ns {\n    __attribute__((noinline)) int h(int x) %s\n}\n' "$body" >> ni/ni.sic
printf 'struct L {\n    int n;\n    __attribute__((noinline)) int m(L *self, int x) %s\n}\n' "$body" >> ni/ni.sic
printf 'int F(int y) { L l; return g(y) + g(y + 1) + pub(y) + pub(y + 1) + ns::h(y) + ns::h(y + 1) + l.m(y) + l.m(y + 1); }\n' >> ni/ni.sic
if "$SIC" -O2 --emit-module ni 2>err; then
    # The functions ni_F still calls, by relocation (a static one's may be against
    # its section, `.text.g`).
    calls="$(objdump -dr ni/libni.a | awk '/<ni_F>:/{p=1} p&&/^$/{exit} p' | awk '/R_X86_64_PLT32/{print $3}' \
        | sed -E 's/^\.text\.//; s/-0x[0-9a-f]+$//' | sort -u | tr '\n' ' ')"
    if [ "$calls" = "g ni_L__m ni_ns__h ni_pub " ]; then ok "module-noinline"; else bad "module-noinline" "calls left: $calls"; fi
else
    bad "module-noinline" "$(cat err)"
fi
cd ..

# ── a private struct's methods stay in the module (not exported, so they can be
# inlined); a public struct's are exported ──
mkdir -p pvt/pv && cd pvt
printf 'module pv;\nprivate struct L {\n    int n;\n    int add(L *self, int k) { self->n += k; return self->n; }\n}\n' > pv/pv.sic
printf 'struct P {\n    int n;\n    int add(P *self, int k) { self->n += k; return self->n; }\n}\n' >> pv/pv.sic
printf 'int F(int y) { L l; l.n = y; P p; p.n = y; return l.add(1) + p.add(2); }\n' >> pv/pv.sic
if "$SIC" -O2 --emit-module pv 2>err; then
    if nm pv/libpv.a | grep -q ' T pv_P__add$' && ! nm pv/libpv.a | grep -q ' T pv_L__add$'; then
        ok "private-methods"
    else
        bad "private-methods" "$(nm pv/libpv.a | grep add)"
    fi
else
    bad "private-methods" "$(cat err)"
fi
cd ..

# ── a module's functions named like the C library's (`free`, `write`, `abort`):
# the runtime's and the compiler's calls still reach the C library (a string
# release called the module's `free` and crashed) ──
mkdir -p libcnames/lm libcnames/app && cd libcnames
cat > lm/lm.sic <<'EOF'
module lm;
struct buf { usize n; u32 *data; }
string greet(string s) { return "hi " + s; }
buf make(u32 n) { buf b; b.n = n; b.data = new u32(n); return b; }
void free(buf *b) { del b->data; b->data = NULL; }
i32 write(i32 x) { return x * 2; }
static i32 abort(i32 x) { return x + 1; }
i32 uses(i32 x) { buf b = make(4); free(&b); return write(x) + abort(x); }
i32 churn(string s) { string t = s + "!"; return (i32)t.size; }
EOF
cat > app/main.sic <<'EOF'
import lm;
#include <stdio.h>
int main()
{
    string g = lm::greet("there");
    auto b = lm::make(3);
    lm::free(&b);
    printf("%s %d %d %d %d\n", g.ptr, lm::write(21), lm::uses(5), b.data == NULL, lm::churn("abc"));
    return 0;
}
EOF
if "$SIC" -O2 --emit-module lm 2>err && "$SIC" -O2 -I lm app/main.sic -o app/main 2>>err; then
    out="$(./app/main 2>&1)"
    if [ "$out" = "hi there 42 16 1 4" ]; then ok "module-libc-names"; else bad "module-libc-names" "$out"; fi
else
    bad "module-libc-names" "$(head -5 err)"
fi
cd ..

# ── function attributes in a module, on exported functions (`<module>_f`) and in
# a namespace (`ns__f`): weak, section, visibility and used were all lost ──
mkdir -p fnattr/at && cd fnattr
cat > at/at.sic <<'EOF'
module at;
namespace ns {
    __attribute__((weak)) int wk(int x) { return x + 1; }
    __attribute__((section(".text.mine"))) int sec(int x) { return x + 2; }
    __attribute__((visibility("hidden"))) int hid(int x) { return x + 3; }
    __attribute__((used)) static int keep(int x) { return x + 4; }
}
__attribute__((weak)) int twk(int x) { return x + 1; }
__attribute__((section(".text.mine2"))) int tsec(int x) { return x + 2; }
__attribute__((visibility("hidden"))) int thid(int x) { return x + 3; }
int F(int y) { return ns::wk(y) + ns::sec(y) + ns::hid(y) + twk(y) + tsec(y) + thid(y); }
EOF
if "$SIC" -O2 --emit-module at 2>err; then
    syms="$(nm at/libat.a)"; secs="$(readelf -SW at/libat.a)"; vis="$(readelf -sW at/libat.a)"
    if grep -q ' W at_ns__wk$' <<< "$syms" && grep -q ' W at_twk$' <<< "$syms" \
        && grep -q ' t ns__keep$' <<< "$syms" \
        && grep -q '\.text\.mine ' <<< "$secs" && grep -q '\.text\.mine2 ' <<< "$secs" \
        && grep -q 'HIDDEN.*at_ns__hid$' <<< "$vis" && grep -q 'HIDDEN.*at_thid$' <<< "$vis"; then
        ok "module-fn-attributes"
    else
        bad "module-fn-attributes" "$(grep -E 'wk|keep' <<< "$syms" | tr '\n' ' ')"
    fi
else
    bad "module-fn-attributes" "$(cat err)"
fi
cd ..

# ── which preprocessor: $SIC_CPP, $CPP unless it is sic itself, the built-in one,
# sic-cpp, cpp ──
mkdir -p cpporder && cd cpporder
printf '#!/bin/sh\nprintf "int from_wrapper;\\n"\n' > mycpp
chmod +x mycpp
printf 'int from_source;\n' > a.c
printf 'int second;\n' > b.c
if SIC_CPP="$PWD/mycpp" CPP=cpp "$SIC" -E a.c | grep -q from_wrapper; then ok "cpp-order-sic-cpp-first"; else bad "cpp-order-sic-cpp-first" "SIC_CPP not used"; fi
if env -u SIC_CPP CPP="$PWD/mycpp" "$SIC" -E a.c | grep -q from_wrapper; then ok "cpp-order-env"; else bad "cpp-order-env" "CPP not used"; fi
if env -u SIC_CPP CPP="$SIC -E" "$SIC" -E a.c | grep -q from_source; then ok "cpp-order-env-self"; else bad "cpp-order-env-self" "CPP naming sic itself should be ignored"; fi
if env -u SIC_CPP CPP="cc -E" "$SIC" -E a.c | grep -q from_source; then ok "cpp-order-env-words"; else bad "cpp-order-env-words" "CPP with arguments"; fi
if [ "$(SIC_CPP="$PWD/mycpp" "$SIC" -print-cpp-builtin)" = no ]; then ok "cpp-builtin-off"; else bad "cpp-builtin-off" "SIC_CPP should turn it off"; fi
if printf 'int on_stdin;\n' | env -u SIC_CPP -u CPP "$SIC" -E - | grep -q on_stdin; then ok "cpp-stdin"; else bad "cpp-stdin" "input on stdin"; fi
env -u SIC_CPP -u CPP "$SIC" -c a.c 2>err && env -u SIC_CPP -u CPP "$SIC" -c b.c 2>>err
if [ -f a.o ] && [ -f b.o ]; then ok "cpp-sources"; else bad "cpp-sources" "$(cat err)"; fi
cat > two.c <<'EOF'
#define ONLY_HERE 1
int one(void) { return ONLY_HERE; }
EOF
cat > three.c <<'EOF'
#ifdef ONLY_HERE
#error a macro of the file before
#endif
int main(void) { return __COUNTER__; }
EOF
if env -u SIC_CPP -u CPP "$SIC" two.c three.c -o twothree 2>err && ./twothree; then ok "cpp-two-units"; else bad "cpp-two-units" "$(cat err)"; fi
cd ..

# ── which back end: -fbackend=, else $SIC_BACKEND, else the first built in ──
mkdir -p backends && cd backends
printf 'int main(void) { return 42; }\n' > a.c
# The back ends built in: known ones, one at least (Cranelift, LLVM or both).
if "$SIC" -print-backends | grep -qxE 'cranelift|llvm' && ! "$SIC" -print-backends | grep -qvxE 'cranelift|llvm'; then
    ok "backend-list"
else
    bad "backend-list" "$("$SIC" -print-backends | tr '\n' ' ')"
fi
first="$("$SIC" -print-backends | head -1)"
if "$SIC" -fbackend="$first" a.c -o a 2>err; ./a; [ $? -eq 42 ]; then ok "backend-select"; else bad "backend-select" "$(cat err)"; fi
if "$SIC" -fbackend=nosuch -c a.c 2>err; then bad "backend-unknown" "accepted"
elif grep -q "unknown back end 'nosuch'" err; then ok "backend-unknown"; else bad "backend-unknown" "$(cat err)"; fi
if SIC_BACKEND=nosuch "$SIC" -c a.c 2>err; then bad "backend-env" "not honoured"
elif SIC_BACKEND=nosuch "$SIC" -fbackend="$first" -c a.c 2>err; then ok "backend-env"; else bad "backend-env" "-fbackend should win: $(cat err)"; fi
cd ..

# ── a constant is a constant, at -O0 too; -fno-const-fold is there to compare ──
mkdir -p folded && cd folded
printf 'int main() { return "h\xc3\xa9llo".length + ("a" + "b").length + ("x").size; }\n' > f.sic
"$SIC" -O0 --emit-ir f.sic > ir 2>err
if awk '/^fn main/,/^}/' ir | grep -qE 'call .*@f|malloc' ; then bad "fold-O0" "main still calls: $(awk '/^fn main/,/^}/' ir | grep -E 'call' | head -2)"
else ok "fold-O0"; fi
"$SIC" -O0 -fno-const-fold f.sic -o g 2>err; ./g; a=$?
"$SIC" -O0 f.sic -o h 2>err; ./h; b=$?
if [ "$a" -eq 8 ] && [ "$b" -eq 8 ]; then ok "fold-same-value"; else bad "fold-same-value" "unfolded $a, folded $b"; fi
# In a type, an enum, an assertion: each is its own parse.
printf 'enum E { A = "abcd".length, B }\nstruct S { unsigned f : "abc".length; int a["ab".size]; }\nint x __attribute__((aligned("abcd".size)));\n_Static_assert(sizeof(struct S) == 12, "s");\nint main() { S s; s.f = 15; return (int)E::B * 8 + s.f - 5; }\n' > c.sic
if "$SIC" -O0 c.sic -o c 2>err; ./c; [ $? -eq 42 ]; then ok "fold-contexts"; else bad "fold-contexts" "$(cat err)"; fi
printf '_Static_assert("ab".length == 3, "x");\nint main() { return 0; }\n' > d.sic
if "$SIC" -c d.sic -o d.o 2>err; then bad "fold-assert" "a false assertion passed"; else ok "fold-assert"; fi
cd ..

# ── hidden visibility: attribute, pragma, -fvisibility=; reached without a GOT, on
# every back end. Linux's vDSO links with no dynamic relocation only so. ──
mkdir -p visible && cd visible
cat > h.c <<'EOF'
extern int hid __attribute__((visibility("hidden")));
extern int dflt;
__attribute__((visibility("hidden"))) int hdef = 1;
#pragma GCC visibility push(hidden)
extern int pr;
#pragma GCC visibility pop
int after;
int f(void) { return hid + dflt + hdef + pr + after; }
EOF
printf 'int shown __attribute__((visibility("default"))) = 1;\nint gone = 1;\nint fn(void) { return shown + gone; }\n' > g.c
cat > v.c <<'EOF'
extern const char data[] __attribute__((visibility("hidden")));
extern const char page[] __attribute__((visibility("hidden")));
int get(void) { return data[0] + (page == data); }
EOF
printf 'SECTIONS { PROVIDE(data = . - 0x6000); page = data + 0x1000; . = SIZEOF_HEADERS; .hash : { *(.hash) } .dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) } .text : { *(.text*) } .dynamic : { *(.dynamic) } }\n' > v.lds
for b in $("$SIC" -print-backends); do
    "$SIC" -fbackend=$b -O2 -fpic -w -c h.c -o h.o 2>err
    hid="$(readelf -sW h.o | awk '$6=="HIDDEN"{print $8}' | sort | tr '\n' ' ')"
    if [ "$hid" = "hdef hid pr " ]; then ok "visibility-$b"; else bad "visibility-$b" "hidden: $hid; $(cat err)"; fi
    "$SIC" -fbackend=$b -fvisibility=hidden -fpic -w -c g.c -o g.o 2>err
    hid="$(readelf -sW g.o | awk '$6=="HIDDEN"{print $8}' | sort | tr '\n' ' ')"
    if [ "$hid" = "fn gone " ]; then ok "fvisibility-$b"; else bad "fvisibility-$b" "hidden: $hid; $(cat err)"; fi
    # As Linux's vDSO: linker-script symbols, and no dynamic relocation.
    "$SIC" -fbackend=$b -O2 -fpic -w -c v.c -o v.o 2>err
    if ld -o v.so -shared -Bsymbolic -T v.lds v.o 2>>err && [ "$(readelf -rW v.so | grep -c 'R_X86')" = 0 ]; then ok "visibility-link-$b"; else bad "visibility-link-$b" "$(readelf -rW v.so | grep 'R_X86'; cat err)"; fi
done
if "$SIC" -print-backends | grep -qx llvm; then
    "$SIC" -fbackend=llvm -O2 -fpic -w -c h.c -o h.o 2>err
    got="$(readelf -rW h.o | awk '/GOTPCREL/{print $5}' | sort | tr '\n' ' ')"
    if [ "$got" = "after dflt " ]; then ok "visibility-no-got"; else bad "visibility-no-got" "GOT: $got"; fi
fi
cd ..

# ── non-PIC code reaches every symbol directly: Linux's link rejects a GOT entry ──
mkdir -p nogot && cd nogot
cat > a.c <<'EOF'
extern int x;
extern int w __attribute__((weak));
int d = 1;
extern void h(void);
extern void wf(void) __attribute__((weak));
int f(void) { h(); if (wf) wf(); return x + d + (&w != 0); }
EOF
for b in $("$SIC" -print-backends); do
    for fl in -fno-PIE -mcmodel=kernel; do
        "$SIC" -fbackend=$b -O2 $fl -w -c a.c -o a.o 2>err
        got="$(readelf -rW a.o | grep -c GOT)"
        if [ -s a.o ] && [ "$got" = 0 ]; then ok "no-got-$b$fl"; else bad "no-got-$b$fl" "$(readelf -rW a.o | grep GOT; cat err)"; fi
    done
done
cd ..

# ── -mno-red-zone: nothing below the stack pointer (in Linux an interrupt writes
# there). A leaf function is what would use it. ──
mkdir -p redzone && cd redzone
cat > a.c <<'EOF'
int f(int n) { volatile int a[16]; for (int i = 0; i < 16; i++) a[i] = n + i; return a[n & 15]; }
EOF
for b in $("$SIC" -print-backends); do
    "$SIC" -fbackend=$b -O2 -mno-red-zone -w -c a.c -o a.o 2>err
    objdump -d --no-show-raw-insn a.o > d
    if grep -q 'sub .*,%rsp' d; then ok "no-red-zone-$b"; else bad "no-red-zone-$b" "$(cat err d | head -20)"; fi
done
cd ..

# ── -m32: i386 with the LLVM back end (whatever the default back end): the
# System V i386 data model and calling convention. Run freestanding (no 32-bit
# libc needed): `_start` and the exit syscall in assembly, linked by ld. ──
if "$SIC" -print-backends | grep -qx llvm; then
mkdir -p m32 && cd m32
cat > sizes.c <<'EOF'
struct S { char c; double d; long long l; };
struct L { char c; long double v; };
_Static_assert(sizeof(long) == 4 && sizeof(void *) == 4 && sizeof(long double) == 12, "data model");
_Static_assert(sizeof(struct S) == 20 && _Alignof(double) == 4 && sizeof(struct L) == 16, "layout");
_Static_assert(sizeof(__builtin_va_list) == 4 && sizeof(sizeof 0) == 4 && sizeof((char *)0 - (char *)0) == 4, "types");
_Static_assert(sizeof(1L) == 4 && sizeof(1LL) == 8 && sizeof(3000000000) == 8 && sizeof(0xffffffff) == 4, "literals");
#if !defined(__i386__) || defined(__x86_64__) || __SIZEOF_POINTER__ != 4 || !defined(__ILP32__)
#error "i386 macros"
#endif
EOF
if "$SIC" -m32 -c sizes.c -o sizes.o 2>err && file sizes.o | grep -qE "ELF 32-bit.*(80386|i386)"; then ok "m32-data-model"; else bad "m32-data-model" "$(head -5 err; file sizes.o)"; fi
cat > start.s <<'EOF'
	.globl _start
_start:
	call main
	movl %eax, %ebx
	movl $1, %eax
	int $0x80
EOF
cat > prog.c <<'EOF'
#include <stdarg.h>
struct S { char c; double d; long long l; };
struct Big { long long x[3]; char c; };
__attribute__((noinline)) static struct S mk(int x) { struct S s = { 1, x, x * 2LL }; return s; }
__attribute__((noinline)) static struct Big add(struct Big a, struct Big b) { for (int i = 0; i < 3; i++) a.x[i] += b.x[i]; a.c ^= b.c; return a; }
__attribute__((noinline)) static long long sum(int n, ...) {
    va_list ap; va_start(ap, n); long long s = 0;
    for (int i = 0; i < n; i++) { s += va_arg(ap, int); s += va_arg(ap, long long); s += (long long)va_arg(ap, double); }
    struct S t = va_arg(ap, struct S); va_end(ap);
    return s + t.c + t.l;
}
__attribute__((noinline)) static long double third(long double v) { return v / 3; }
int main(void) {
    struct S s = mk(21);
    struct Big a = { { 1, 2, 3 }, 'a' }, b = { { 10LL << 33, 20, 30 }, 3 };
    struct Big c = add(a, b);
    long long v = sum(2, 1, 1LL << 33, 2.5, -2, 5LL, 4.0, s);
    if (s.c != 1 || s.d != 21 || s.l != 42) return 1;
    if (c.x[0] != (10LL << 33) + 1 || c.x[2] != 33 || c.c != ('a' ^ 3)) return 2;
    if (v != (1LL << 33) + 53) return 3;
    if (third(9.0L) != 3.0L) return 4;
    return 42;
}
EOF
if "$SIC" -m32 -O2 -ffreestanding -fno-pic -c prog.c -o prog.o 2>err && as --32 start.s -o start.o 2>>err \
    && ld -m elf_i386 -static -nostdlib -o prog start.o prog.o 2>>err; then
    ./prog; rc=$?
    if [ "$rc" = 42 ]; then ok "m32-run"; else bad "m32-run" "rc=$rc"; fi
else bad "m32-run" "$(head -5 err)"; fi
# Inline assembly is LLVM's own (the operand-passing helpers are x86-64 code).
cat > asm.c <<'EOF'
static int add(int a, int b) { __asm__("addl %1, %0" : "+r"(a) : "rm"(b) : "cc"); return a; }
static int named(int x) { int r; __asm__("leal 1(%[in]), %[out]" : [out] "=r"(r) : [in] "r"(x)); return r; }
static void inc(int *p) { __asm__ volatile("incl %0" : "+m"(*p)); }
static int low(unsigned x) { unsigned char b; __asm__("movb %b1, %0" : "=q"(b) : "q"(x)); return b; }
static int zero(int x) { _Bool z; __asm__("testl %1, %1" : "=@ccz"(z) : "r"(x)); return z; }
static unsigned long long wide(unsigned long long v) { __asm__("addl $1, %%eax; adcl $0, %%edx" : "+A"(v)); return v; }
static int jump(int x) { __asm__ goto("testl %0, %0\n\tjnz %l[yes]" : : "r"(x) : "cc" : yes); return 1; yes: return 2; }
static int getpid(void) { int r; __asm__ volatile("int $0x80" : "=a"(r) : "a"(20) : "memory"); return r; }
__asm__(".globl seven\nseven:\n\tmovl $7, %eax\n\tret\n");
int seven(void);
int main(void) {
    int m = 41; inc(&m);
    if (add(40, 2) != 42 || named(41) != 42 || m != 42 || low(0x1234) != 0x34) return 1;
    if (!zero(0) || zero(3) || wide(0xffffffffULL) != 0x100000000ULL) return 2;
    if (jump(0) != 1 || jump(5) != 2 || getpid() <= 0 || seven() != 7) return 3;
    return 42;
}
EOF
for o in -O0 -O2; do
    if "$SIC" -m32 $o -ffreestanding -fno-pic -c asm.c -o asm.o 2>err && ld -m elf_i386 -static -nostdlib -o asmprog start.o asm.o 2>>err; then
        ./asmprog; rc=$?
        if [ "$rc" = 42 ]; then ok "m32-asm$o"; else bad "m32-asm$o" "rc=$rc"; fi
    else bad "m32-asm$o" "$(head -5 err)"; fi
done
cd ..
fi

# ── what sic accepts but does not do is a warning: options (one line, the last of
# a kind wins), attributes on a definition, alloca without a dynamic stack. Plain
# -Werror does not make them errors (Linux and QEMU build with it), -Werror=name
# does. ──
mkdir -p ignored && cd ignored
printf 'int f(void) { return 1; }\n' > a.c
# Cranelift implements none of the mitigations (LLVM: see mitigations-llvm).
CL=""; "$SIC" -print-backends | grep -qx cranelift && CL="-fbackend=cranelift"
"$SIC" $CL -Werror -fstack-protector-strong -mfunction-return=thunk-extern -fsanitize=address -c a.c -o a.o 2>err; rc=$?
if [ "$rc" = 0 ] && [ "$(grep -c 'ignored-option' err)" = 1 ] && grep -q 'fsanitize=address' err \
    && { [ -z "$CL" ] || { grep -q 'fstack-protector-strong' err && grep -q 'mfunction-return' err; }; }; then
    ok "ignored-option"; else bad "ignored-option" "rc=$rc $(cat err)"; fi
"$SIC" -fstack-protector-strong -fno-stack-protector -mfunction-return=keep -c a.c -o a.o 2>err
"$SIC" -fsanitize=address -Wno-ignored-option -c a.c -o a.o 2>>err
if [ ! -s err ]; then ok "ignored-option-off"; else bad "ignored-option-off" "$(cat err)"; fi
if ! "$SIC" -fsanitize=address -Werror=ignored-option -c a.c -o a.o 2>/dev/null; then ok "ignored-option-werror"; else bad "ignored-option-werror" "compiled"; fi
# An optimization level sic does not know is an error (it was -O0, silently).
if ! "$SIC" -Ofoo -c a.c -o a.o 2>/dev/null && "$SIC" -Ofast -c a.c -o a.o && "$SIC" -Og -c a.c -o a.o; then ok "opt-level"; else bad "opt-level" "-Ofoo accepted or -Ofast/-Og refused"; fi
cat > attr.c <<'EOF'
typedef int (__attribute__((ms_abi)) *efi_fn)(int);
struct st { efi_fn f; };
int __attribute__((ms_abi)) proto(int);
__attribute__((ms_abi)) int entry(int a) { return a; }
EOF
# `ms_abi` is implemented (it was an unsupported-attribute warning on a
# definition): no warning for any of its forms.
"$SIC" -Werror -c attr.c -o attr.o 2>err; rc=$?
if [ "$rc" = 0 ] && [ ! -s err ]; then
    ok "ms-abi-attribute"; else bad "ms-abi-attribute" "rc=$rc $(cat err)"; fi
printf 'int f(int n) { char *p = __builtin_alloca(n); p[0] = 1; return p[0]; }\n' > al.c
for b in $("$SIC" -print-backends); do
    "$SIC" -fbackend=$b -Werror -c al.c -o al.o 2>err; rc=$?
    n=$(grep -c 'unsupported-alloca' err)
    case $b in llvm) want=0 ;; *) want=1 ;; esac
    if [ "$rc" = 0 ] && [ "$n" = "$want" ]; then ok "unsupported-alloca-$b"; else bad "unsupported-alloca-$b" "rc=$rc $(cat err)"; fi
done
cd ..

# ── Linux's mitigations with the LLVM back end (as clang): return thunks,
# retpolines through the external thunks with the cs prefix, the stack protector
# with Linux's guard (none where `no_stack_protector`), and the call padding
# (none where `notrace`). ──
if "$SIC" -print-backends | grep -qx llvm; then
mkdir -p mitig && cd mitig
cat > k.c <<'EOF'
extern void use(char *);
int call(int (*f)(int), int x) { return f(x) + 1; }
int arr(int n) { char buf[64]; buf[n & 63] = 1; use(buf); return buf[0]; }
__attribute__((patchable_function_entry(0, 0))) int traced_not(int x) { return x * 3; }
__attribute__((no_stack_protector)) int early(int n) { char b[32]; b[n & 31] = 2; use(b); return b[1]; }
unsigned tsc(void) { unsigned lo, hi; asm volatile("rdtsc" : "=a"(lo), "=d"(hi)); asm volatile("" ::: "memory"); return lo ^ hi; }
void panic(const char *, ...) __attribute__((__noreturn__));
int checked(int x) { if (x < 0) panic("neg"); return x + 1; }
EOF
"$SIC" -fbackend=llvm -O2 -mcmodel=kernel -fno-PIE -mno-red-zone -mretpoline-external-thunk -mindirect-branch-cs-prefix \
    -mfunction-return=thunk-extern -fstack-protector-strong -mstack-protector-guard-reg=gs \
    -mstack-protector-guard-symbol=__ref_stack_chk_guard -fpatchable-function-entry=16,16 -Werror -c k.c -o k.o 2>err
objdump -dr --no-show-raw-insn k.o > d 2>>err
fn() { awk -v f="<$1>:" '$2 == f {on=1; next} /^[0-9a-f]+ </ {on=0} on' d; }
why=""
grep -q "ignored-option" err && why="$why warned;"
fn call | grep -q "cs call" && fn call | grep -q "__x86_indirect_thunk_r11" || why="$why no retpoline;"
[ "$(grep -c '__x86_return_thunk' d)" = 6 ] && ! grep -qw "ret" d || why="$why returns;"
# Inline assembly is LLVM's own: no helper function (and its naked `ret`).
grep -q "__sic_asm" d && why="$why asm helper;"
# Nothing after a call of a noreturn function (objtool: "missing __noreturn").
fn checked | grep -v '^\s*$' | tail -1 | grep -q 'R_X86_64_PLT32.*panic' || why="$why code after noreturn;"
fn arr | grep -q "%gs:" && fn arr | grep -q "__stack_chk_fail" || why="$why no guard;"
fn early | grep -q "__stack_chk_fail" && why="$why guard in no_stack_protector;"
[ "$(readelf -rW k.o | grep -A20 __patchable_function_entries | grep -c 'R_X86_64_64')" = 5 ] || why="$why padding;"
if [ -z "$why" ]; then ok "mitigations-llvm"; else bad "mitigations-llvm" "$why $(head -3 err)"; fi
cd ..
fi

# ── -g: DWARF lines and functions on both back ends; with LLVM also the
# parameters, locals and types (a struct through a pointer too). Run in gdb when
# there is one. ──
mkdir -p dbg && cd dbg
cat > g.c <<'EOF'
struct pt { int x; double y; char name[8]; struct pt *next; };
__attribute__((noinline)) int work(struct pt *p, int k) {
    int sum = p->x * k;
    return sum + (int)p->y;
}
int main(int argc, char **argv) {
    struct pt a = { 3, 1.5, "abc", 0 };
    (void)argv;
    return work(&a, argc + 4) == 16 ? 0 : 1;
}
EOF
for b in $("$SIC" -print-backends); do
    "$SIC" -fbackend=$b -g -O0 g.c -o g 2>err || { bad "debug-info-$b" "$(head -3 err)"; continue; }
    if ! readelf -S g | grep -q '\.debug_line' || ! readelf --debug-dump=info g 2>/dev/null | grep -q 'DW_TAG_subprogram'; then
        bad "debug-info-$b" "no DWARF"; continue; fi
    if command -v gdb >/dev/null; then
        out="$(gdb -batch -ex 'break work' -ex run -ex 'bt' -ex 'print k' -ex 'print p->name' -ex 'next' -ex 'print sum' ./g 2>&1)"
        why=""
        echo "$out" | grep -q '^#1 .* in main .* at g.c:9' || why="$why bt;"
        if [ "$b" = llvm ]; then
            echo "$out" | grep -q '= 5$' || why="$why k;"
            echo "$out" | grep -q '"abc' || why="$why p->name;"
            echo "$out" | grep -q '= 15$' || why="$why sum;"
        fi
        if [ -z "$why" ]; then ok "debug-info-$b"; else bad "debug-info-$b" "$why $(echo "$out" | tail -6)"; fi
    else ok "debug-info-$b"; fi
done
cd ..

# ── binary input given as C (`-x c`) is an error, not an abort of the built-in
# preprocessor: a lone \x05 byte (its internal "pending macro" mark) indexed an
# empty name. ──
mkdir -p binin && cd binin
printf 'int x;\005\n\177ELF\001\001\001\005\n' > bin.o
"$SIC" -x c -E bin.o -o out.i 2>err; rc=$?
"$SIC" -x c -c bin.o -o out.o 2>>err; rc2=$?
if [ "$rc" -le 1 ] && [ "$rc2" = 1 ] && ! grep -q "bounds check" err; then ok "binary-input"; else bad "binary-input" "rc=$rc/$rc2 $(head -3 err)"; fi
cd ..

# ── an input without a source suffix is a linker input (gcc): musl links its
# libtool-style `.lo` objects, which sic preprocessed as C; `-x c` makes one a
# source whatever its suffix. ──
mkdir -p linkinput && cd linkinput
printf 'int seven(void) { return 7; }\n' > lib.c
printf 'int seven(void);\nint main(void) { return seven(); }\n' > main.txt
"$SIC" -c lib.c -o lib.lo 2>err
"$SIC" -x c main.txt -x none lib.lo -o prog 2>>err && ./prog; rc=$?
if [ "$rc" = 7 ]; then ok "lo-link-input"; else bad "lo-link-input" "rc=$rc $(head -5 err)"; fi
cd ..

# ── --version names the back end in use (Linux's /proc/version), `clang`, and
# the compiler's identifier (doc/version.md) ──
for b in $("$SIC" -print-backends); do
    case $b in llvm) want=LLVM ;; *) want=Cranelift ;; esac
    v="$(SIC_BACKEND=$b "$SIC" --version | head -1)"
    case "$v" in *"clang compatible, $want, "[C-][Ll][Pp][Ii][Oo][Bb][Dd]")") ok "version-$b" ;; *) bad "version-$b" "$v" ;; esac
    v="$(SIC_BACKEND=nonsense "$SIC" -fbackend=$b --version | head -1)"
    case "$v" in *"clang compatible, $want, "[C-][Ll][Pp][Ii][Oo][Bb][Dd]")") ok "version-flag-$b" ;; *) bad "version-flag-$b" "$v" ;; esac
done

# ── an array parameter is a pointer, in a function type too: not a vector under
# -mno-sse. Linux's dm.c: u8 id[16] in a struct's function pointer. ──
mkdir -p nosse && cd nosse
cat > a.c <<'EOF'
typedef unsigned char u8;
typedef int ints[4];
struct ops { int (*get)(void *d, u8 id[16]); int (*four)(ints a); };
int f(struct ops *o, u8 *x, int *y) { return o->get(o, x) + o->four(y); }
int h(ints a) { return a[1]; }
EOF
for b in $("$SIC" -print-backends); do
    if "$SIC" -fbackend=$b -O2 -mno-sse -mno-mmx -mno-sse2 -w -c a.c -o a.o 2>err; then ok "array-param-nosse-$b"; else bad "array-param-nosse-$b" "$(cat err)"; fi
done
cd ..

# ── the LLVM back end, when this sic has it ──
if "$SIC" -print-backends | grep -qx llvm; then
    mkdir -p llvm && cd llvm
    # A variable named only by asm or by its section stays, an alias is its target.
    cat > keep.c <<'EOF'
#include <setjmp.h>
static int table[2] __attribute__((used)) = { 1, 2 };
extern int same[2] __attribute__((alias("table")));
static int by_asm = 40;
int in_sec __attribute__((section("sic_mine"))) = 2;
extern int __start_sic_mine[];
int main(void)
{
    jmp_buf j;
    volatile int a = 0;
    int v;
    __asm__("movl by_asm(%%rip), %0" : "=r"(v));
    if (&same[0] != &table[0]) return 1;
    if (setjmp(j)) return a;
    a = v + *__start_sic_mine;
    longjmp(j, 1);
}
EOF
    for o in -O0 -O2; do
        if "$SIC" -fbackend=llvm $o -w keep.c -o keep 2>err; ./keep; [ $? -eq 42 ]; then ok "llvm-keep$o"; else bad "llvm-keep$o" "$(cat err)"; fi
    done
    # Objects of both back ends in one program (when this sic has both).
    if "$SIC" -print-backends | grep -qx cranelift; then
        printf 'long twice(long x) { return x * 2; }\n' > a.c
        printf 'long twice(long);\nint main(void) { return twice(21); }\n' > b.c
        if "$SIC" -fbackend=llvm -O2 -c a.c -o a.o 2>err && "$SIC" -fbackend=cranelift -c b.c -o b.o 2>>err && "$SIC" a.o b.o -o ab 2>>err; ./ab; [ $? -eq 42 ]; then ok "llvm-mixed"; else bad "llvm-mixed" "$(cat err)"; fi
        # A binary says what built it: both, when both did.
        cmt="$(readelf -p .comment ab 2>/dev/null)"
        if echo "$cmt" | grep -q "backend: llvm)" && echo "$cmt" | grep -q "backend: cranelift)"; then ok "llvm-comment"; else bad "llvm-comment" "got: $cmt"; fi
    fi
    cd ..
fi

# ── `-S` keeps inline assembly as text: kbuild makes asm-offsets.h and
# devicetable-offsets.h from the `.ascii "->SYM value"` lines (with LLVM they
# were bytes of an object written back, and every OFF_* was missing). The `.s`
# assembles without warnings, with the producer in `.comment`. ──
mkdir -p asmout && cd asmout
cat > off.c <<'EOF'
#include <stddef.h>
struct dev_id { unsigned short flags, vendor; void *data; };
#define DEFINE(sym, val) asm volatile("\n.ascii \"->" #sym " %0 " #val "\"" : : "i" (val))
int main(void) { DEFINE(SIZE_dev_id, sizeof(struct dev_id)); DEFINE(OFF_dev_id_data, offsetof(struct dev_id, data)); return 0; }
EOF
for b in $("$SIC" -print-backends); do
    for o in -O0 -O2; do
        why=""
        if "$SIC" -fbackend=$b $o -S off.c -o off.s 2>err; then
            defs="$(sed -ne 's:^[[:space:]]*\.ascii[[:space:]]*"\(.*\)".*:\1:; /^->/{s:^->\([^ ]*\) [\$#]*\([^ ]*\) .*:#define \1 \2:; p;}' off.s | tr '\n' ' ')"
            [ "$defs" = "#define SIZE_dev_id 16 #define OFF_dev_id_data 8 " ] || why="$why offsets: '$defs';"
            "$CC" -c off.s -o off.o 2>err || why="$why assembling: $(head -2 err);"
            [ -s err ] && why="$why as warned: $(head -2 err);"
            readelf -p .comment off.o 2>/dev/null | grep -q "backend: $b)" || why="$why no producer;"
        else
            why="$(head -3 err)"
        fi
        if [ -z "$why" ]; then ok "asm-text-$b$o"; else bad "asm-text-$b$o" "$why"; fi
    done
done
cd ..

# ── What objtool and Linux's i386 vDSO need (every back end where it applies):
# a `default: BUG();` stays unreachable; -fno-delete-null-pointer-checks keeps
# the code after a WARN that a NULL write follows (LLVM); a noreturn function,
# and one grown by its own inlining, are not inlined as small; `-m32` `.S`
# files are i386, and `aligned(2 * sizeof(long))` is the target's. ──
mkdir -p objtool && cd objtool
cat > sw.c <<'EOF'
struct vq { int layout; };
int fa(const struct vq *), fb(const struct vq *);
#define BUG() do { asm volatile("nop\n1:\tud2"); __builtin_unreachable(); } while (0)
int more(const struct vq *q) { int ret; switch (q->layout) { case 0: ret = fa(q); break; case 1: ret = fb(q); break; default: BUG(); break; } return ret; }
EOF
cat > nul.c <<'EOF'
void *pop(void **s) { if (__builtin_expect(!*s, 0)) { asm volatile("nop\n1:\tud2\n\tnop"); return 0; } return *s; }
void fill(void **s, int v) { int *n = pop(s); __builtin_memset(n, 0, 64); n[1] = v; }
EOF
cat > inl.c <<'EOF'
struct regs { long r15, r14, r13, r12, rbp, rbx, r11, r10, r9, r8, rax, rcx, rdx, rsi, rdi, flags; };
extern long img; extern int *hdr; void save(void), load(void), shutdown(struct regs *), kexec(long); int trylock(void); void unlock(void);
static inline __attribute__((always_inline)) void setup(struct regs *n, struct regs *o) {
    if (o) { *n = *o; return; }
    asm volatile("movq %%r15,%0" : "=m"(n->r15));
    asm volatile("movq %%r14,%0" : "=m"(n->r14));
    asm volatile("movq %%r13,%0" : "=m"(n->r13));
    asm volatile("movq %%r12,%0" : "=m"(n->r12));
    asm volatile("movq %%rbp,%0" : "=m"(n->rbp));
    asm volatile("movq %%rbx,%0" : "=m"(n->rbx));
    asm volatile("movq %%r11,%0" : "=m"(n->r11));
    asm volatile("movq %%r10,%0" : "=m"(n->r10));
    asm volatile("movq %%r9,%0" : "=m"(n->r9));
    asm volatile("movq %%r8,%0" : "=m"(n->r8));
    asm volatile("movq %%rax,%0" : "=m"(n->rax));
    asm volatile("movq %%rcx,%0" : "=m"(n->rcx));
    asm volatile("movq %%rdx,%0" : "=m"(n->rdx));
    asm volatile("movq %%rsi,%0" : "=m"(n->rsi));
    asm volatile("movq %%rdi,%0" : "=m"(n->rdi));
    asm volatile("pushf; pop %0" : "=m"(n->flags));
}
void crash_inner(struct regs *r) { if (trylock()) { if (img) { struct regs f; setup(&f, r); save(); shutdown(&f); kexec(img); } unlock(); } }
void crash(struct regs *r) { if (img) crash_inner(r); }
void __attribute__((noreturn)) restart(unsigned t) { load(); asm volatile("ljmpl *%0" : : "m"(hdr[4]), "D"(t)); __builtin_unreachable(); }
void emergency(int m) { if (m == 3) restart(0); load(); }
EOF
fn() { objdump -d --no-show-raw-insn "$1" | awk -v f="<$2>:" '$2 == f {on=1; next} /^$/ {on=0} on'; }
for b in $("$SIC" -print-backends); do
    why=""
    "$SIC" -fbackend=$b -O2 -fno-PIE -c sw.c -o sw.o 2>err || why="$why sw: $(head -2 err);"
    # After the asm's ud2 only a trap may follow (objtool: "unreachable instruction").
    fn sw.o more | awk '/ud2/{seen=1; next} seen && !/ud2|^\s*$/{bad=1} END{exit !bad}' && why="$why code after BUG();"
    "$SIC" -fbackend=$b -O2 -fno-PIE -c inl.c -o inl.o 2>err || why="$why inl: $(head -2 err);"
    fn inl.o crash | grep -q "r12," && why="$why grown function inlined;"
    fn inl.o emergency | grep -q "ljmp" && why="$why noreturn function inlined;"
    if [ "$b" = llvm ]; then
        "$SIC" -fbackend=llvm -O2 -fno-delete-null-pointer-checks -fno-PIE -c nul.c -o nul.o 2>err || why="$why nul: $(head -2 err);"
        fn nul.o fill | grep -q "mov *%esi,0x4(%r" || why="$why code after WARN dropped;"
    fi
    if [ -z "$why" ]; then ok "objtool-shapes-$b"; else bad "objtool-shapes-$b" "$why"; fi
done
if "$SIC" -print-backends | grep -qx llvm; then
    printf '#ifdef __x86_64__\n#error not i386\n#endif\n\t.text\n\t.globl f\nf:\tpushl %%ecx\n\tpopl %%ecx\n\tret\n' > s32.S
    cat > al.c <<'EOF'
struct list_head { struct list_head *next, *prev; };
struct page { unsigned long flags; struct list_head lru; int ref; } __attribute__((__aligned__(2 * sizeof(unsigned long))));
struct folio { union { struct { unsigned long flags; struct list_head lru; }; struct page page; }; };
_Static_assert(sizeof(struct page) == 4 * sizeof(long), "page size");
_Static_assert(_Alignof(struct page) == 2 * sizeof(long), "page align");
_Static_assert(__builtin_offsetof(struct folio, lru) == sizeof(long), "lru");
EOF
    why=""
    "$SIC" -m32 -c s32.S -o s32.o 2>err && readelf -h s32.o | grep -q "Intel 80386" || why="$why .S: $(head -2 err);"
    "$SIC" -m32 -c al.c -o al.o 2>err || why="$why aligned: $(head -2 err);"
    "$SIC" -c al.c -o al64.o 2>err || why="$why aligned 64: $(head -2 err);"
    if [ -z "$why" ]; then ok "m32-kernel-shapes"; else bad "m32-kernel-shapes" "$why"; fi
fi
cd ..

echo
echo "Passed $pass/$((pass+fail))"
[ "$fail" -eq 0 ]
