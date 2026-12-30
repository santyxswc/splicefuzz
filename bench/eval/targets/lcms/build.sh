#!/bin/sh
# @file build.sh
# @brief Builds Little CMS and the harness of FuzzBench for a transform.
# @details bench/eval/targets.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS and LINK of the fuzzer, or of the neutral program.
#          The steps are the ones of FuzzBench.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0
set -eu

cd library
./autogen.sh
./configure
make -j "$JOBS"
# The header uses `register`, which C++17 does not have, and C++17 is what the clang of
# the image speaks by default. The one of FuzzBench did not yet.
# shellcheck disable=SC2086
$CXX $CXXFLAGS -std=c++14 ../cms_transform_fuzzer.cc -I include/ src/.libs/liblcms2.a \
    $LINK -o "$OUT/target"
cp ../seed "$SEEDS/"
