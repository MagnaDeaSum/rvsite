#!/bin/sh
# build-macos-intel.sh -- macOS Intel (x86_64)
# Runs directly on a Mac; on Linux, cross-compiling requires SDKROOT pointing to MacOSX*.sdk
exec sh "$(dirname "$0")/build.sh" macos-intel
