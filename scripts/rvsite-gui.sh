#!/bin/sh
# ============================================================================
# rvsite-gui.sh -- Android / Termux graphical workflow
#
#     sh scripts/rvsite-gui.sh [file]
#
# With a file argument: first generate the full report with the CLI (-a), then open the offline HTML viewer;
# Without a file argument: just open the viewer and pick the report file in the page.
# The viewer is pure offline HTML + SVG: no network, never runs the sample.
# ============================================================================

. "$(dirname "$0")/common.sh"

BIN=${RVSITE_CLI:-"$RVSITE_BIN/rvsite-android32"}
GUI="$RVSITE_ROOT/scripts/gui.html"

[ -x "$BIN" ] || die "CLI not found: $BIN
     Run sh scripts/build-android32.sh first, or set RVSITE_BIN=<executable>"
[ -f "$GUI" ] || die "Viewer file not found: $GUI"

if [ $# -ge 1 ]; then
    file=$1
    [ -f "$file" ] || die "Sample file not found: $file"
    # Report name uses the input file's basename, in the current directory so the GUI can find it easily
    base=${file##*/}
    report="${base}.report.txt"
    log "Generating report: $file -> $report"
    "$BIN" -a -o "$report" "$file" || die "Failed to generate report"
    log "Report generated: $(pwd)/$report (open it with Choose report in the GUI)"
fi

# Pick an opener based on the environment; if none exists, just print the path so the user can open it in a browser
if command -v termux-open >/dev/null 2>&1; then
    termux-open "$GUI"
elif command -v am >/dev/null 2>&1; then
    am start -a android.intent.action.VIEW -d "file://$GUI" -t text/html
elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$GUI"
else
    log "Open this in a browser: $GUI"
fi
