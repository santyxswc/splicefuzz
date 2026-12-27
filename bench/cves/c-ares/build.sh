#!/bin/sh
# @file build.sh
# @brief Builds c-ares and the harness of google/fuzzer-test-suite.
# @details bench/cves/bench.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS, CPPFLAGS and LINK of the engine.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0
set -eu

cd library
./buildconf
./configure --disable-shared
make -j "$JOBS" libcares.la
# shellcheck disable=SC2086
$CXX $CXXFLAGS $CPPFLAGS -I. "$HARNESS/target.cc" .libs/libcares.a $LINK -o "$OUT/target"
