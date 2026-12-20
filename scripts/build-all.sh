#!/bin/sh
# build-all.sh -- build all targets (equivalent to build.sh all)
# To build a single platform, use the matching build-<platform>.sh, or simply sh build.sh <target>
exec sh "$(dirname "$0")/build.sh" all
