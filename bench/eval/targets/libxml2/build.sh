#!/bin/sh
# @file build.sh
# @brief Builds libxml2 and its own harness for XML.
# @details bench/eval/targets.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS and LINK of the fuzzer, or of the neutral program.
#          The steps are the ones of FuzzBench.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0
set -eu

cd library
./autogen.sh --disable-shared --without-debug --without-ftp --without-http \
    --without-legacy --without-python
make -j "$JOBS"
cd fuzz
make fuzz.o xml.o
# shellcheck disable=SC2086
$CXX $CXXFLAGS xml.o fuzz.o -o "$OUT/target" $LINK ../.libs/libxml2.a \
    -Wl,-Bstatic -lz -llzma -Wl,-Bdynamic

# The project makes its seeds from its tests, in the form that the harness reads.
make seed/xml.stamp
cp seed/xml/* "$SEEDS/"
