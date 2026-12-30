# @file dev.Dockerfile
# @brief Development images: the stable toolchain with clang and the project's
#        tools, and on top of it the pinned nightly used for fuzzing and Miri.
# @author Santiago Caicedo
# @date 2026-12-25
# @since 0.1.0
# @copyright Apache-2.0

FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS stable

# The base image is pinned by digest; Debian drops old package versions, so
# pinning them here would only break the build. git is here because cargo-deny
# clones the advisory database with it.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git xz-utils \
    && rm -rf /var/lib/apt/lists/*

# The C runtime, the test programs and the targets are compiled with clang.
# Debian's own is several majors behind, so it comes from the LLVM project's
# repository. The key is accepted only if it has this fingerprint: sqv prints
# the fingerprint of the key that signed the index. The repository keeps only
# the last build of each major, so the major is what is pinned. llvm-23
# provides llvm-ar and llvm-symbolizer; the sanitizers of this build look for
# the second at /usr/bin/llvm-symbolizer-23. clang-tidy-23 checks the C runtime
# (`cargo xtask runtime`).
# hadolint ignore=DL3008
RUN key=/etc/apt/keyrings/apt.llvm.org.asc \
    && fingerprint=6084F3CF814B57C1CF12EFD515CF4D18AF4F7421 \
    && fetch() { curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-all-errors -o "$1" "$2"; } \
    && fetch "$key" https://apt.llvm.org/llvm-snapshot.gpg.key \
    && fetch /tmp/InRelease https://apt.llvm.org/trixie/dists/llvm-toolchain-trixie-23/InRelease \
    && signer=$(sqv --keyring "$key" --cleartext --output /tmp/index /tmp/InRelease) \
    && [ "$signer" = "$fingerprint" ] \
    && rm /tmp/InRelease /tmp/index \
    && echo "deb [signed-by=$key] https://apt.llvm.org/trixie/ llvm-toolchain-trixie-23 main" \
        >/etc/apt/sources.list.d/llvm.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends clang-23 clang-tidy-23 libclang-rt-23-dev lld-23 \
        llvm-23 \
    && rm -rf /var/lib/apt/lists/*

# The Windows and macOS targets are for `cargo check` of the crates that do not
# depend on the platform; nothing is linked for them. The same crates are built
# for x86_64-unknown-none, which has no standard library. The musl target is the
# one of the released binary.
RUN rustup component add rustfmt clippy llvm-tools \
    && rustup target add x86_64-unknown-none x86_64-unknown-linux-musl \
        x86_64-pc-windows-msvc aarch64-apple-darwin

COPY install-tool.sh tools.lock /opt/splicefuzz/
RUN /opt/splicefuzz/install-tool.sh cargo-nextest cargo-deny cargo-vet cargo-llvm-cov cargo-auditable \
        cargo-mutants

# The test of SARIF validates against the schema of OASIS, which is in the
# repository (testing/schemas). It is the last layer, so the ones above stay.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-jsonschema \
    && rm -rf /var/lib/apt/lists/*

# Containers run as an arbitrary uid on a read-only root: the registry lives in
# a volume and anything written to HOME goes to the tmpfs. An empty
# DEBUGINFOD_URLS keeps the symbolizer from looking for debug files online.
ENV CARGO_HOME=/cargo HOME=/tmp DEBUGINFOD_URLS= PATH=/usr/lib/llvm-23/bin:$PATH

FROM stable AS nightly

# Miri needs a standard library built for it. It is built here, while there is
# network, and MIRI_SYSROOT makes cargo miri use it as it is.
ENV RUSTUP_TOOLCHAIN=nightly-2026-12-18 MIRI_SYSROOT=/opt/miri-sysroot
RUN rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --no-self-update \
        --component miri --component rust-src \
    && CARGO_HOME=/tmp/cargo cargo miri setup \
    && rm -rf /tmp/cargo \
    && /opt/splicefuzz/install-tool.sh cargo-fuzz

# libFuzzer is C++ and is compiled together with every fuzz target; clang does
# it, so g++ is not installed. The prebuilt cargo-fuzz is a musl binary and
# takes its own target as the default, so fuzzing commands pass
# --target x86_64-unknown-linux-gnu.
ENV CXX=clang++
