# SIC — Slightly Improved C

Slightly Improved C is a programming language that borrows a lot from C, but is
not afraid to introduce breaking changes in order to improve it.

The compiler (`siccomp/`, a Rust workspace) has two front ends sharing one back
end:

  - a **C front end** — it compiles ordinary C, enough to build real codebases
    (SQLite, QEMU, [the Linux kernel](#linux)); and
  - a **SIC front end** — the memory-safe, undefined-behaviour-free language
    described in [sic.md](sic.md).

Both lower to a typed IR (`sic-ir`), are optimized by `sic-opt`, and are compiled
to native code by a **Cranelift** back end (`sic-cranelift`), or by an optional
**LLVM** back end (`sic-llvm`), built in only when asked for. See
[doc/backends.md](doc/backends.md).

## Dependencies

  - A **Rust toolchain** (`cargo`, stable) to build the compiler.
  - A **C compiler / linker** (`cc`, gcc or clang) — `sic` links object files
    through it, and it is the bootstrapping compiler.
  - A system libc with headers, for compiling C and for some tests.
  - Optionally **LLVM 21**, for the LLVM back end (`--backend llvm`); a sic built
    with it needs `libLLVM` at run time.

## Build

`build.sh` builds the compiler and then builds + installs the shipped standard
library (`import std;`) into the compiler's module sysroot:

    ./build.sh release        # or: ./build.sh debug (default)
    ./build.sh release --backend cranelift,llvm   # back ends built in: cranelift (default), llvm, a list, or all;
                                                  # the first listed is the default

That is just a wrapper around `cargo`; you can also build the compiler alone:

    cd siccomp && cargo build --release

The binary lands at `siccomp/target/release/sic` (or `.../debug/sic`).

Release packages (tarballs, `.deb`, `.rpm` for Ubuntu 24.04/26.04, Debian 12/13
and Fedora 43) are built in containers by `release/release.sh` from a tag or any
commit; see [release/README.md](release/README.md).

## Usage

    sic hello.c   -o hello       # compile C and link a binary
    sic hello.sic -o hello       # compile SIC and link a binary
    ./hello

    sic -c foo.c -o foo.o        # compile to an object file, don't link
    sic -S foo.c                 # write GNU assembler text (foo.s), as gcc -S does
    sic --emit-ir foo.sic        # dump sic's textual IR instead of compiling
    sic -O2 foo.c -o foo         # optimize (0 | 1 | 2 | 3 | s | z)
    sic -fbackend=llvm foo.c     # pick a built-in back end (or $SIC_BACKEND)
    sic -m32 -c foo.c            # i386, with the LLVM back end when sic has it

`sic` accepts the usual `-o -c -O -D -I -l -L -W` flags for gcc/clang
compatibility; see `sic --help`.

## Tests

    ./compiletest_rust.sh        # the compile/run test suite (tests/)
    ./moduletest.sh              # the module-system tests
    ./check.sh                   # build both profiles and both back ends, run every suite
                                 # with each back end and the compile tests at every -O level

Benchmarks comparing sic against gcc and rustc live in `benchmarks/` (`./benchmarks/run.sh`).

## Linux

`sic` builds an unmodified Linux 7.3 `defconfig`, and the kernel boots to a login
prompt:

![Linux 7.3 built with sic, logged in under QEMU, /proc/version naming the sic compiler](screenshots/boot-linux-7.3.png)

    make CC=/path/to/siccomp/target/release/sic -j20
    SIC_BACKEND=llvm make CC=/path/to/siccomp/target/release/sic -j20   # with the LLVM back end

So far it has run under QEMU/KVM with a small busybox system. Still missing are
the retpoline and return-thunk mitigations, the stack protector and patchable
function entries, so such a kernel is for testing, not for production.

## Status

The SIC language features in [sic.md](sic.md) are largely implemented; a few
advanced items remain partial or planned (noted inline there).
