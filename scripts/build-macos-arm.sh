#!/bin/sh
# build-macos-arm.sh -- macOS Apple Silicon (aarch64)
# Runs directly on a Mac; on Linux, cross-compiling requires SDKROOT pointing to MacOSX*.sdk
exec sh "$(dirname "$0")/build.sh" macos-arm
