#!/bin/sh
# @file build.sh
# @brief Builds libpng and its own harness for reading an image.
# @details bench/eval/targets.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS and LINK of the fuzzer, or of the neutral program.
#          The steps are the ones of FuzzBench, which runs the script of the project.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0
set -eu

cd library
# From contrib/oss-fuzz/build.sh: no files, no warnings, no writing.
sed -e "s/option STDIO/option STDIO disabled/" \
    -e "s/option WARNING /option WARNING disabled/" \
    -e "s/option WRITE enables WRITE_INT_FUNCTIONS/option WRITE disabled/" \
    scripts/pnglibconf.dfa >scripts/pnglibconf.dfa.temp
mv scripts/pnglibconf.dfa.temp scripts/pnglibconf.dfa
autoreconf -f -i
./configure --with-libpng-prefix=OSS_FUZZ_
make -j "$JOBS" libpng16.la
# shellcheck disable=SC2086
$CXX $CXXFLAGS -std=c++11 -I. contrib/oss-fuzz/libpng_read_fuzzer.cc \
    -o "$OUT/target" $LINK .libs/libpng16.a -lz

# Every image of the project but the ones that were made to crash it.
find . -name '*.png' | grep -v crashers | while read -r image; do
    cp "$image" "$SEEDS/$(sha256sum "$image" | cut -c1-64)"
done
