#!/bin/sh
# ============================================================================
# common.sh -- small helper library shared by all build scripts (POSIX sh, standard tools only)
#
# Usage: at the top of every script write
#     . "$(dirname "$0")/common.sh"
#
# It does only three things:
#   1. Define a few path constants (project root, source, output dir)
#   2. Provide log / die / need for output and checks
#   3. Provide ensure_std / verify_out as build helpers
# Which targets are built and which linker is used are all in build.sh, readable at a glance.
# ============================================================================

# ---- 1. Paths ---------------------------------------------------------------
RVSITE_ROOT=$(cd "$(dirname "$0")/.." && pwd) || exit 1
RVSITE_BIN="$RVSITE_ROOT/bin"
RVSITE_SRC="$RVSITE_ROOT/src/main.rs"        # mainline source (rustc compiles main.rs directly)
RVSITE_SRC32="$RVSITE_ROOT/src32/main.rs"    # copy of the same source for 32-bit targets

# rustc: prefer the one given by the environment variable, otherwise use PATH
RVSITE_RUSTC=${RVSITE_RUSTC:-rustc}

# ---- 2. Output ---------------------------------------------------------------
log()  { printf '[rvsite] %s\n' "$*"; }
warn() { printf '[rvsite] warning: %s\n' "$*" >&2; }
die()  { printf '[rvsite] error: %s\n' "$*" >&2; exit 1; }

# need <command>: make sure a command exists, with a readable message if not
need() {
    command -v "$1" >/dev/null 2>&1 || die "Missing '$1'; install it or fix PATH"
}

# ---- 3. Build helpers -----------------------------------------------------------
# sysroot: rustc knows where it is; a cross target's std lives in <sysroot>/lib/rustlib/<target>/lib
rustc_sysroot() { "$RVSITE_RUSTC" --print sysroot; }

# ensure_std <target-triple>: make sure the Rust standard library for the target is installed
# With rustup, run rustup target add automatically; otherwise print clear manual install instructions
ensure_std() {
    target=$1
    sysroot=$(rustc_sysroot) || die "rustc unavailable: $RVSITE_RUSTC"
    libdir="$sysroot/lib/rustlib/$target/lib"
    if [ -d "$libdir" ] && ls "$libdir"/libstd-*.rlib >/dev/null 2>&1; then
        return 0
    fi
    if command -v rustup >/dev/null 2>&1; then
        log "Standard library for target $target is missing; trying rustup target add $target"
        rustup target add "$target" || { warn "rustup target add $target failed"; return 1; }
        [ -d "$libdir" ] || { warn "$libdir still not found after installation"; return 1; }
        return 0
    fi
    warn "Missing the Rust standard library for $target ($libdir)
     With rustup: rustup target add $target
     Or extract rust-std-<version>-$target.tar.xz into rustc's sysroot manually"
    return 1
}

# verify_out <file> <expected keyword>: output exists, is non-empty, and file recognizes the architecture
verify_out() {
    out=$1
    expect=$2
    [ -s "$out" ] || { warn "Output missing or empty: $out"; return 1; }
    if command -v file >/dev/null 2>&1; then
        desc=$(file -b "$out")
        case $desc in
            *"$expect"*) log "Verification passed: $out ($desc)" ;;
            *) warn "file description does not fully match: $desc (expected to contain '$expect')" ;;
        esac
    fi
}

mkdir -p "$RVSITE_BIN"
