#!/bin/sh
# @file build.sh
# @brief Builds OpenSSL and the harness of google/fuzzer-test-suite.
# @details bench/cves/bench.py runs it in a copy of the sources, with CC, CXX,
#          CFLAGS, CXXFLAGS, CPPFLAGS and LINK of the engine.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0
set -eu

cd library
# The assembly of this version is generated as in a normal build. Its make does
# not work in parallel.
CC="$CC $CFLAGS $CPPFLAGS" ./config
make build_libs
# shellcheck disable=SC2086
$CXX $CXXFLAGS $CPPFLAGS -Iinclude "$HARNESS/target.cc" libssl.a libcrypto.a $LINK -o "$OUT/target"
# The harness reads the certificate and its key from here, once.
mkdir "$OUT/runtime"
cp ../server.pem ../server.key "$OUT/runtime/"
