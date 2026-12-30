#!/bin/sh
# @file build.sh
# @brief Builds RE2 and the harness of FuzzBench.
# @details bench/eval/targets.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS and LINK of the fuzzer, or of the neutral program.
#          The steps are the ones of FuzzBench.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0
set -eu

cd library
make -j "$JOBS" obj/libre2.a
# shellcheck disable=SC2086
$CXX $CXXFLAGS ../target.cc -I . obj/libre2.a -lpthread $LINK -o "$OUT/target"

# The benchmark has no seed. This is the one that FuzzBench writes for the
# fuzzers that need one. The harness returns at once for less than 3 bytes.
printf hi >"$SEEDS/default_seed"
