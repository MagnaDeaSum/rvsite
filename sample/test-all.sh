#!/bin/sh
# ============================================================================
# test-all.sh -- run every example in sample/ through each static flow of rvsite
#
#     sh sample/test-all.sh                      # auto-find a usable binary in bin/
#     sh sample/test-all.sh /path/to/rvsite     # specify the program to test
#     sh sample/test-all.sh "" full             # full also runs -T source compile checks
#
# Pass criteria: an exit code outside 0/2/3/4 (3 = unrecognized, an expected degradation) or output containing "panicked"
#       counts as a failure; truncated / malformed samples on the degradation path are not errors.
# Output: one line per example, then "[test-all] files=N runs=M failures=K"; K=0 means pass.
# Read-only: the script never executes the samples, it only feeds them to rvsite for analysis.
# ============================================================================
set -u

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(dirname -- "$SAMPLE_DIR")
TMP=${TMPDIR:-/tmp}/rvsite-test-all.$$
mkdir -p "$TMP" || exit 1
trap 'rm -rf "$TMP"' EXIT INT TERM

RV=${1:-}
if [ -z "$RV" ]; then
    case $(uname -s 2>/dev/null) in
        Linux)   RV="$ROOT/bin/rvsite-linux64" ;;
        Darwin)
            case $(uname -m 2>/dev/null) in
                arm64) RV="$ROOT/bin/rvsite-macos-arm" ;;
                *)     RV="$ROOT/bin/rvsite-macos-intel" ;;
            esac ;;
        MINGW*|MSYS*|CYGWIN*) RV="$ROOT/bin/rvsite-win64.exe" ;;
        *)       RV="$ROOT/bin/rvsite-linux64" ;;
    esac
fi
[ -x "$RV" ] || [ -f "$RV" ] || { echo "rvsite not found: $RV"; exit 2; }
MODE=${2:-quick}

nfile=0; nrun=0; nfail=0

# run_case <description> <file> <args...>  -- one call counts as one run
run_case() {
    tag=$1; f=$2; shift 2
    nrun=$((nrun + 1))
    out=$("$RV" "$@" "$f" 2>&1)
    rc=$?
    case $rc in 0|2|3|4) ;; *) nfail=$((nfail + 1)); printf '  FAIL[%s] %s rc=%s %s\n' "$tag" "$f" "$rc" "$(printf '%s' "$out" | head -c 200)"; return ;; esac
    case $out in *panicked*) nfail=$((nfail + 1)); printf '  FAIL[%s] %s panicked\n' "$tag" "$f" ;; esac
}

echo "[test-all] rvsite = $RV   mode = $MODE"
echo "[test-all] sample dir = $SAMPLE_DIR"
echo

# ---------------------------------------------------------------------------
# Which switches to run for a file: decided by its group, to avoid misuses like feeding [LIST] to nasm.
# ---------------------------------------------------------------------------
test_one() {
    f=$1; rel=${f#"$SAMPLE_DIR"/}; group=${rel%%/*}
    nfile=$((nfile + 1))
    printf '%-62s ' "$rel"

    run_case detect "$f"
    run_case header "$f" -H
    run_case lang   "$f" -l
    run_case xrefs  "$f" -v
    run_case api    "$f" -A
    run_case asm    "$f" -d
    run_case all    "$f" -a -o "$TMP/report.txt"
    run_case source "$f" -S -o "$TMP/src.wrong"
    run_case decomp "$f" -D -o "$TMP/dec.wrong"

    case $group in
        wasm|dex-apk|zip-jar|ar|pyinstaller|pyc|luac|malformed)
            run_case contents "$f" -C ;;
        class)
            run_case jasmin "$f" -J -d ;;
        intel-hex|raw)
            run_case raw-x64   "$f" -r x64
            run_case raw-arm64 "$f" -r arm64
            run_case raw-jvm   "$f" -r jvm ;;
    esac
    case $group in
        pyinstaller)
            run_case extract "$f" -e "$TMP/unpacked" ;;
    esac
    if [ "$MODE" = full ]; then
        run_case testsrc "$f" -T
    fi
    echo OK
}

# Traverse in a stable order: format groups -> compiled/by-language -> compiled/by-platform
# Write the listing to a file before reading it: a pipe would run while in a subshell and lose the counters.
# Exclude only the tool scripts in the sample/ root and the sources in compiled/src/;
# shebang/hello.sh, shebang/hello.py and intel-hex/dump.txt are all samples to be tested.
find "$SAMPLE_DIR" -mindepth 2 -type f \
     ! -path "$SAMPLE_DIR/compiled/src/*" \
     ! -path "$SAMPLE_DIR/compiled/*.py" \
     ! -path "$SAMPLE_DIR/rvsite-bin/*" \
     -print | sort > "$TMP/list"
while IFS= read -r f; do test_one "$f"; done < "$TMP/list"

echo
echo "[test-all] files=$nfile runs=$nrun failures=$nfail"
[ "$nfail" -eq 0 ] && echo "[test-all] all passed ✔" || echo "[test-all] failures present ✘"
[ "$nfail" -eq 0 ]
