#!/bin/sh
# build-linux32.sh -- Linux x86 32-bit
# Needs the i686-unknown-linux-gnu libstd and 32-bit libc/crt (Ubuntu: gcc-multilib)
exec sh "$(dirname "$0")/build.sh" linux32
