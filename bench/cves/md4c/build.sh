#!/bin/sh
# @file build.sh
# @brief Builds MD4C and our harness.
# @details bench/cves/bench.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS, CPPFLAGS and LINK of the engine.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0
set -eu

# shellcheck disable=SC2086
$CC $CFLAGS $CPPFLAGS -Ilibrary/md4c -Ilibrary/md2html "$HARNESS/harness.c" library/md4c/md4c.c \
    library/md2html/render_html.c library/md2html/entity.c $LINK -o "$OUT/target"
