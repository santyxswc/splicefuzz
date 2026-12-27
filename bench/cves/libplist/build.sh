#!/bin/sh
# @file build.sh
# @brief Builds libplist and its own harness.
# @details bench/cves/bench.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS, CPPFLAGS and LINK of the engine.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0
set -eu

cd library
NOCONFIGURE=1 ./autogen.sh
./configure --disable-shared --without-cython
make -j "$JOBS" -C libcnary
make -j "$JOBS" -C src libplist.la
# shellcheck disable=SC2046,SC2086
$CXX $CXXFLAGS $CPPFLAGS -Iinclude ../xplist_fuzzer.cc src/.libs/libplist.a $LINK \
    $(pkg-config --libs libxml-2.0) -o "$OUT/target"
