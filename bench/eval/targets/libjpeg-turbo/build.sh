#!/bin/sh
# @file build.sh
# @brief Builds libjpeg-turbo and its own harness for decompression.
# @details bench/eval/targets.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS and LINK of the fuzzer, or of the neutral program.
#          The steps are the ones of FuzzBench, which runs the script of the project.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0
set -eu

cd library
# FuzzBench and the project build all six harnesses. This one is the fuzz_target
# of the benchmark, and the only one that is built here. CMake takes a list for what is
# linked, and a list has semicolons.
cmake . -DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_STATIC=1 -DENABLE_SHARED=0 \
    -DCMAKE_C_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
    -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
    -DREQUIRE_SIMD=1 -DWITH_FUZZ=1 -DFUZZ_BINDIR="$OUT" -DFUZZ_LIBRARY="$(echo "$LINK" | tr ' ' ';')" -DFUZZER_SUFFIX=
make -j "$JOBS" libjpeg_turbo_fuzzer
cp "$(find . -name libjpeg_turbo_fuzzer -type f)" "$OUT/target"

# FuzzBench also names the images of the library, in a directory that its image
# does not have, so its archive of seeds has only these.
find ../corpora/afl-testcases/jpeg* ../corpora/bugs/decompress* -type f | while read -r image; do
    cp "$image" "$SEEDS/$(sha256sum "$image" | cut -c1-64)"
done
