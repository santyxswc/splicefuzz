#!/bin/sh
# @file build.sh
# @brief Builds cJSON and our harness.
# @details bench/cves/bench.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS, CPPFLAGS and LINK of the engine.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0
set -eu

# shellcheck disable=SC2086
$CC $CFLAGS $CPPFLAGS -Ilibrary "$HARNESS/harness.c" library/cJSON.c $LINK -lm -o "$OUT/target"
