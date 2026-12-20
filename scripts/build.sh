#!/bin/sh
# ============================================================================
# build.sh -- the single build entry point for rvsite
#
#     sh scripts/build.sh <target> [<target> ...]
#     sh scripts/build.sh all              # build every target in the table below, in order
#
# Target          Rust target triple           Output (all in bin/)
# ------------    -------------------------  ---------------------------
# linux64         x86_64-unknown-linux-gnu   rvsite-linux64
# linux32         i686-unknown-linux-gnu     rvsite-linux32
# win64           x86_64-pc-windows-gnu      rvsite-win64.exe (Linux cross-build)
# macos-intel     x86_64-apple-darwin        rvsite-macos-intel
# macos-arm       aarch64-apple-darwin       rvsite-macos-arm
# android32       armv7-linux-androideabi    rvsite-android32
#
# Design principles:
#   * One configuration for the sources -- TARGET / SRC / OUT / LINKER are fixed
#     in the target table below, and compilation happens only in build_one();
#   * Cross-compiling = rustc --target <triple> + the matching libstd + the matching linker.
#     If any of the three is missing, it errors out clearly instead of silently skipping.
#   * All outputs land in the project's bin/ directory.
#
# Optional environment variables:
#   RVSITE_RUSTC       rustc path (default: rustc on PATH)
#   RVSITE_LINKER      force a linker (skip auto-detection)
#   SDKROOT            macOS SDK directory (needed for macOS targets)
#   ANDROID_NDK_HOME   Android NDK directory (needed for android32)
#   ANDROID_API        Android API level (default 21)
# ============================================================================

. "$(dirname "$0")/common.sh"

ALL_TARGETS="linux64 linux32 win64 macos-intel macos-arm android32"

usage() {
    cat <<'EOF'
Usage: sh scripts/build.sh <target|all> [<target> ...]

Targets: linux64  linux32  win64  macos-intel  macos-arm  android32  all
Example: sh scripts/build.sh linux64
      sh scripts/build.sh all
      SDKROOT=/path/to/MacOSX.sdk sh scripts/build.sh macos-arm
EOF
}

# ---------------------------------------------------------------------------
# find_linker <target>: write the result into the global LINKER; die if not found
# ---------------------------------------------------------------------------
# On failure, print the reason and return 1 (do not exit directly, so all mode can summarize failures)
linker_error() { warn "$1"; return 1; }

find_linker() {
    if [ -n "$RVSITE_LINKER" ]; then LINKER=$RVSITE_LINKER; return; fi
    case $1 in
        linux64)
            # rustc calls cc itself for native targets, no explicit linker needed
            LINKER="" ;;
        linux32)
            # i686-unknown-linux-gnu's rustc defaults to `cc -m32`;
            # as long as 32-bit libc/crt is installed, no linker needs to be specified
            LINKER="" ;;
        win64)
            if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
                LINKER=$(command -v x86_64-w64-mingw32-gcc)
            else
                linker_error "win64 cross-build needs MinGW-w64 (x86_64-w64-mingw32-gcc)
     Ubuntu: apt install gcc-mingw-w64-x86-64-posix
     or set RVSITE_LINKER=<linker path>" || return 1
            fi ;;
        macos-intel | macos-arm)
            # Apple targets use Rust's bundled rust-lld (ld64 compatible) + macOS SDK
            sysroot=$(rustc_sysroot)
            LINKER="$sysroot/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
            [ -x "$LINKER" ] || LINKER=$(command -v rust-lld || true)
            [ -n "$LINKER" ] || { linker_error "rust-lld (bundled with the Rust toolchain) not found"; return 1; }
            [ -n "$SDKROOT" ] || { linker_error "macOS targets need SDKROOT pointing to MacOSX*.sdk
     Download it from https://github.com/phracker/MacOSX-SDKs/releases"; return 1; } ;;
        android32)
            api=${ANDROID_API:-21}
            if [ -n "$ANDROID_NDK_HOME" ]; then
                LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi${api}-clang"
            elif command -v armv7a-linux-androideabi21-clang >/dev/null 2>&1; then
                LINKER=$(command -v armv7a-linux-androideabi21-clang)
            elif command -v arm-linux-gnueabihf-gcc >/dev/null 2>&1; then
                LINKER=$(command -v arm-linux-gnueabihf-gcc)
            else
                linker_error "android32 needs the Android NDK clang or arm-linux-gnueabihf-gcc
     Set ANDROID_NDK_HOME, or install gcc-arm-linux-gnueabihf" || return 1
            fi
            [ -x "$LINKER" ] || [ -n "$(command -v "$LINKER" 2>/dev/null)" ] ||
                { linker_error "linker does not exist: $LINKER"; return 1; } ;;
    esac
}

# ---------------------------------------------------------------------------
# build_one <target>: one complete compile
# ---------------------------------------------------------------------------
build_one() {
    name=$1
    case $name in
        linux64)
            TARGET=x86_64-unknown-linux-gnu
            OUT="$RVSITE_BIN/rvsite-linux64"
            SRC=$RVSITE_SRC
            EXPECT="x86-64"
            EXTRA="" ;;
        linux32)
            TARGET=i686-unknown-linux-gnu
            OUT="$RVSITE_BIN/rvsite-linux32"
            SRC=$RVSITE_SRC32
            EXPECT="Intel 80386"
            EXTRA="" ;;
        win64)
            TARGET=x86_64-pc-windows-gnu
            OUT="$RVSITE_BIN/rvsite-win64.exe"
            SRC=$RVSITE_SRC
            EXPECT="PE32+"
            # Link the CRT statically so copying the single exe is enough to run it
            EXTRA="-C target-feature=+crt-static -C debuginfo=0" ;;
        macos-intel)
            TARGET=x86_64-apple-darwin
            OUT="$RVSITE_BIN/rvsite-macos-intel"
            SRC=$RVSITE_SRC
            EXPECT="Mach-O"
            EXTRA="" ;;
        macos-arm)
            TARGET=aarch64-apple-darwin
            OUT="$RVSITE_BIN/rvsite-macos-arm"
            SRC=$RVSITE_SRC
            EXPECT="Mach-O"
            EXTRA="" ;;
        android32)
            TARGET=armv7-linux-androideabi
            OUT="$RVSITE_BIN/rvsite-android32"
            SRC=$RVSITE_SRC32
            EXPECT="ARM"
            EXTRA="" ;;
        *)
            die "Unknown target '$name' (available: $ALL_TARGETS)" ;;
    esac

    [ -f "$SRC" ] || { warn "Source not found: $SRC"; return 1; }
    find_linker "$name" || return 1
    ensure_std "$TARGET" || return 1

    log "Target $name"
    log "  triple : $TARGET"
    log "  source : $SRC"
    log "  linker : ${LINKER:-(rustc default)}"
    log "  output : $OUT"

    set -- --edition=2015 -O --target "$TARGET"
    [ -n "$LINKER" ] && set -- "$@" -C "linker=$LINKER"
    # EXTRA is a simple space-separated list of switches, with no values containing spaces
    for a in $EXTRA; do set -- "$@" "$a"; done
    case $name in
        macos-intel | macos-arm)
            # ld64.lld needs an explicit syslibroot to find libSystem
            set -- "$@" -C "link-arg=-syslibroot" -C "link-arg=$SDKROOT" ;;
    esac
    set -- "$@" -o "$OUT" "$SRC"

    if ! "$RVSITE_RUSTC" "$@"; then
        warn "Compile failed: $name ($TARGET)"
        return 1
    fi
    verify_out "$OUT" "$EXPECT" || return 1
}

# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------
[ $# -ge 1 ] || { usage; exit 2; }
need "$RVSITE_RUSTC"

case $1 in
    -h | --help | help) usage; exit 0 ;;
    all) set -- $ALL_TARGETS ;;
esac

failed=""
for t in "$@"; do
    if build_one "$t"; then :; else
        warn "Target $t failed to build, continuing with the next one"
        failed="$failed $t"
    fi
done

if [ -n "$failed" ]; then
    die "The following targets failed to build:$failed"
fi
log "All done, outputs in $RVSITE_BIN"
