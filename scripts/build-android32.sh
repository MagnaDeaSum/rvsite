#!/bin/sh
# build-android32.sh -- Android ARMv7 command-line build
# Native build in Termux: run this script after pkg install rust (leave RVSITE_LINKER empty)
# NDK cross-build: set ANDROID_NDK_HOME (ANDROID_API optional, default 21)
# For the graphical interface, see scripts/rvsite-gui.sh and scripts/gui.html
exec sh "$(dirname "$0")/build.sh" android32
