#!/bin/sh
# @file build.sh
# @brief Builds libxml2 and the harness of google/fuzzer-test-suite.
# @details bench/cves/bench.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS, CPPFLAGS and LINK of the engine.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0
set -eu

cd library
NOCONFIGURE=1 ./autogen.sh
./configure --disable-shared --without-python --without-zlib --without-lzma --without-threads
make -j "$JOBS" libxml2.la
# The harness leaves out a header that older compilers included by themselves.
# shellcheck disable=SC2086
$CXX $CXXFLAGS $CPPFLAGS -Iinclude -include stdint.h "$HARNESS/target.cc" .libs/libxml2.a $LINK -lm -o "$OUT/target"
