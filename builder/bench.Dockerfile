# @file bench.Dockerfile
# @brief Image for measurements: the stable development image, and on top of it
#        AFL++, the build tools of the libraries in the bug bench, and CASR.
# @details Nothing here is part of splicefuzz or of a release, and the image is
#          never published. AFL++ is AGPL-3.0 and runs as a separate program
#          (docs/adr/0003). So does CASR, which is Apache-2.0.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0

# Built here by `./dev.sh images stable`, and not on any registry. The base
# image and the clang are the ones that builder/dev.Dockerfile pins, and the
# layers are shared.
FROM splicefuzz-dev:stable

# The libraries of the bench come from their repositories, without a generated
# configure script. libplist needs a libxml2 that is not the one under test. The
# scripts of bench/ are in Python.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends autoconf automake libtool libxml2-dev make \
        pkgconf python3 \
    && rm -rf /var/lib/apt/lists/*

# The tag v5.03c, by its commit. The checksum is of the archive that GitHub
# makes of that commit.
ARG AFLPP_COMMIT=dbaf11913c1b2702dee5b4d3dcfffd52f1defe50
ARG AFLPP_SHA256=d5f4f72c830526654bebbc637f6164a93c22d7309ce8ba73979abadc42ce5974

# Only what the baseline runs: afl-fuzz, afl-showmap, afl-cc with its PCGUARD
# pass and its runtime, and the driver for libFuzzer harnesses. The pass of
# CMPLOG is here because afl-cc looks for that file to decide whether it can use
# LLVM at all; the baseline does not use it. The headers of
# LLVM, which only the pass needs, are installed and removed in this step, so
# no layer keeps them. They must be of the same build as the clang of the base:
# if the repository of LLVM has a newer one by now, this step fails, and
# `./dev.sh images stable bench` builds both again.
# hadolint ignore=DL3008
RUN source=/tmp/aflpp \
    && prefix=/opt/aflpp \
    && llvm=$(dpkg-query --show --showformat='${Version}' llvm-23) \
    && apt-get update \
    && apt-get install -y --no-install-recommends "llvm-23-dev=$llvm" \
    && mkdir -p "$source" "$prefix/bin" "$prefix/lib/afl" \
    && curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-all-errors -o /tmp/aflpp.tar.gz \
        "https://github.com/AFLplusplus/AFLplusplus/archive/$AFLPP_COMMIT.tar.gz" \
    && echo "$AFLPP_SHA256  /tmp/aflpp.tar.gz" >/tmp/aflpp.sha256 \
    && sha256sum -c /tmp/aflpp.sha256 \
    && tar -xzf /tmp/aflpp.tar.gz -C "$source" --strip-components=1 \
    && build() { make -C "$source" -j4 "CC=clang-23" "CXX=clang++-23" "LLVM_CONFIG=llvm-config-23" \
        "PREFIX=$prefix" "$@"; } \
    && build afl-fuzz afl-showmap \
    && build -f GNUmakefile.llvm ./afl-cc ./SanitizerCoveragePCGUARD.so ./cmplog-routines-pass.so \
        ./afl-compiler-rt.o ./afl-compiler-rt-64.o \
    && make -C "$source/utils/aflpp_driver" LLVM_CONFIG=llvm-config-23 libAFLDriver.a \
    && cp "$source/afl-fuzz" "$source/afl-showmap" "$source/afl-cc" "$prefix/bin/" \
    && ln -s afl-cc "$prefix/bin/afl-c++" \
    && ln -s afl-cc "$prefix/bin/afl-clang-fast" \
    && ln -s afl-cc "$prefix/bin/afl-clang-fast++" \
    && cp "$source/SanitizerCoveragePCGUARD.so" "$source/cmplog-routines-pass.so" \
        "$source/afl-compiler-rt.o" "$source/afl-compiler-rt-64.o" "$source/dynamic_list.txt" \
        "$source/utils/aflpp_driver/libAFLDriver.a" "$source/LICENSE" "$prefix/lib/afl/" \
    && rm -rf "$source" /tmp/aflpp.tar.gz /tmp/aflpp.sha256 \
    && apt-get purge -y --auto-remove llvm-23-dev \
    && rm -rf /var/lib/apt/lists/*

# CASR 2.13.1, the program that its project releases for this platform, by its
# checksum. bench/triage runs three of its tools next to `splicefuzz triage`. It
# would need GDB for a crash without a sanitizer, which that bench does not have.
ARG CASR_SHA256=4a8cafc51aa68a1bff8be92b886c20c66dd4924d41ac30d9b29ac76b3f324ad4
RUN curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-all-errors -o /tmp/casr.tar.xz \
        https://github.com/ispras/casr/releases/download/v2.13.1/casr-x86_64-unknown-linux-gnu.tar.xz \
    && echo "$CASR_SHA256  /tmp/casr.tar.xz" >/tmp/casr.sha256 \
    && sha256sum -c /tmp/casr.sha256 \
    && mkdir /tmp/casr \
    && tar -xJf /tmp/casr.tar.xz -C /tmp/casr --strip-components=1 \
    && mkdir -p /opt/casr/bin \
    && cp /tmp/casr/casr-san /tmp/casr/casr-ubsan /tmp/casr/casr-cluster /opt/casr/bin/ \
    && cp /tmp/casr/LICENSE /opt/casr/ \
    && rm -rf /tmp/casr /tmp/casr.tar.xz /tmp/casr.sha256

# The checkout is mounted, and Python would leave its cache in it.
ENV PATH=/opt/aflpp/bin:/opt/casr/bin:$PATH PYTHONDONTWRITEBYTECODE=1
