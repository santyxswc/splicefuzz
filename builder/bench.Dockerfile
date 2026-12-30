# @file bench.Dockerfile
# @brief Image for measurements: the stable development image, and on top of it
#        AFL++, the build tools of the libraries in the bug bench, CASR, and
#        what the targets of the evaluation need to be built.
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

# The tag v5.05c, by its commit. The checksum is of the archive that GitHub
# makes of that commit.
ARG AFLPP_COMMIT=8cfa1e1db0975a68b5c7713cebbfa4220fc2db04
ARG AFLPP_SHA256=2e8d86cb4348539b873e1fc4836d58854fb55c59795417daadb5680b6a9f2716

# The headers of LLVM for the clang that the stable image had on 2026-12-30, by the
# checksum of their package. See below.
ARG LLVM_DEV_SHA256=fa3077384cf7c6d4e8055e790c49e0d93696b7bdbc0f06335360da4cfc6b6a22

# Only what the baseline runs: afl-fuzz, afl-showmap, afl-cc with its PCGUARD
# pass and its runtime, the four passes of CmpLog, which bench/eval uses, and the
# driver for libFuzzer harnesses. afl-cc also looks for the pass of the routines to
# decide whether it can use LLVM at all. The headers of LLVM, which only the passes
# need, are unpacked and removed in this step, so no layer keeps them. They must be
# of the same build as the clang of the base. The index of the repository of LLVM
# only has the newest one: if the base is older, the package is still in the pool,
# and it is taken from there if it has the checksum above. If not, this step
# fails, and `./dev.sh images stable bench` builds both again.
# hadolint ignore=DL3008
RUN source=/tmp/aflpp \
    && prefix=/opt/aflpp \
    && llvm=$(dpkg-query --show --showformat='${Version}' llvm-23) \
    && apt-get update \
    && mkdir -p "$source" "$prefix/bin" "$prefix/lib/afl" /tmp/llvm \
    && { env --chdir=/tmp/llvm apt-get -o APT::Sandbox::User=root download "llvm-23-dev=$llvm" \
        || { curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-all-errors -o /tmp/llvm/dev.deb \
            "https://apt.llvm.org/trixie/pool/main/l/llvm-toolchain-23/llvm-23-dev_${llvm#*:}_amd64.deb" \
            && echo "$LLVM_DEV_SHA256  /tmp/llvm/dev.deb" >/tmp/llvm/sha256 \
            && sha256sum -c /tmp/llvm/sha256; }; } \
    && dpkg-deb --extract /tmp/llvm/*.deb /tmp/llvm \
    && export CPATH=/tmp/llvm/usr/include/llvm-23:/tmp/llvm/usr/include/llvm-c-23 \
    && curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-all-errors -o /tmp/aflpp.tar.gz \
        "https://github.com/AFLplusplus/AFLplusplus/archive/$AFLPP_COMMIT.tar.gz" \
    && echo "$AFLPP_SHA256  /tmp/aflpp.tar.gz" >/tmp/aflpp.sha256 \
    && sha256sum -c /tmp/aflpp.sha256 \
    && tar -xzf /tmp/aflpp.tar.gz -C "$source" --strip-components=1 \
    && build() { make -C "$source" -j4 "CC=clang-23" "CXX=clang++-23" "LLVM_CONFIG=llvm-config-23" \
        "PREFIX=$prefix" "$@"; } \
    && build afl-fuzz afl-showmap \
    && build -f GNUmakefile.llvm ./afl-cc ./SanitizerCoveragePCGUARD.so ./cmplog-routines-pass.so \
        ./cmplog-instructions-pass.so ./cmplog-switches-pass.so ./split-switches-pass.so \
        ./afl-compiler-rt.o ./afl-compiler-rt-64.o \
    && make -C "$source/utils/aflpp_driver" LLVM_CONFIG=llvm-config-23 libAFLDriver.a \
    && cp "$source/afl-fuzz" "$source/afl-showmap" "$source/afl-cc" "$prefix/bin/" \
    && ln -s afl-cc "$prefix/bin/afl-c++" \
    && ln -s afl-cc "$prefix/bin/afl-clang-fast" \
    && ln -s afl-cc "$prefix/bin/afl-clang-fast++" \
    && cp "$source/SanitizerCoveragePCGUARD.so" "$source/cmplog-routines-pass.so" \
        "$source/cmplog-instructions-pass.so" "$source/cmplog-switches-pass.so" \
        "$source/split-switches-pass.so" \
        "$source/afl-compiler-rt.o" "$source/afl-compiler-rt-64.o" "$source/dynamic_list.txt" \
        "$source/utils/aflpp_driver/libAFLDriver.a" "$source/LICENSE" "$prefix/lib/afl/" \
    && rm -rf "$source" /tmp/aflpp.tar.gz /tmp/aflpp.sha256 /tmp/llvm \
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

# What FuzzBench installs to build libjpeg-turbo, libpng and libxml2, for
# bench/eval: cmake, the assembler, and the headers of zlib and of liblzma. It is
# a layer of its own, so that the ones before it are not built again for it. The
# four are named by their version, and the index that apt verifies has their
# hashes. If the archive of Debian has a newer one by now, this step fails, and
# the version here is changed in a reviewed commit. It adds about 95 MB.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake=3.31.6-2 yasm=1.3.0-7 \
        "zlib1g-dev=1:1.3.dfsg+really1.3.1-1+deb13u1" liblzma-dev=5.8.1-1+deb13u2 \
    && rm -rf /var/lib/apt/lists/*

# The checkout is mounted, and Python would leave its cache in it.
ENV PATH=/opt/aflpp/bin:/opt/casr/bin:$PATH PYTHONDONTWRITEBYTECODE=1
