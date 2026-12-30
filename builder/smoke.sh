#!/bin/sh
# @file smoke.sh
# @brief Smoke test of the built images through dev.sh: toolchains, isolation,
#        clang with its sanitizers, user namespaces, fuzzing and Miri. Works on
#        a copy under tmp-smoke/.
# @author Santiago Caicedo
# @date 2026-12-25
# @since 0.1.0
# @copyright Apache-2.0
set -eu

cd -- "$(dirname -- "$0")/.."
work=tmp-smoke
clang_major=23

# Announces one step.
step() {
    printf '\n== %s\n' "$*"
}

# Fails when the given command succeeds.
must_fail() {
    if "$@"; then
        echo "smoke: expected to fail: $*" >&2
        exit 1
    fi
}

# Fails unless the file, given first, contains the text.
must_contain() {
    grep -F -- "$2" "$1" || {
        cat "$1"
        echo "smoke: not found in $1: $2" >&2
        exit 1
    }
}

[ ! -e "$work" ] || { echo "smoke: $work already exists" >&2; exit 1; }
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work"
cp -R builder/probe "$work/probe"
manifest=$work/probe/Cargo.toml

step "stable toolchain and tools"
./dev.sh run cargo build --manifest-path "$manifest"
./dev.sh run cargo clippy --manifest-path "$manifest" --all-targets -- -D warnings
./dev.sh run cargo fmt --manifest-path "$manifest" --check
./dev.sh run cargo nextest run --manifest-path "$manifest"
./dev.sh run cargo auditable build --manifest-path "$manifest" --target x86_64-unknown-linux-musl
./dev.sh run cargo llvm-cov --version
./dev.sh run cargo deny --version
./dev.sh run cargo vet --version
./dev.sh run cargo mutants --version
./dev.sh run git --version

step "check without a linker: no_std library and std program, Windows and macOS"
for target in x86_64-pc-windows-msvc aarch64-apple-darwin; do
    ./dev.sh run cargo check --manifest-path "$manifest" --target "$target"
done

step "isolation: no network, read-only root, caller's uid"
./dev.sh run curl --version >/dev/null
must_fail ./dev.sh run curl -sS -m 5 https://example.com
must_fail ./dev.sh run touch /probe
must_fail ./dev.sh run touch .git/probe
[ "$(./dev.sh run id -u | tr -d '\r')" = "$(id -u)" ]

step "user namespaces: refused by default, allowed by dev.sh userns"
must_fail ./dev.sh run unshare --user true
./dev.sh userns unshare --user --pid --mount --net --fork --mount-proc true

step "clang $clang_major, sanitizers and coverage callbacks"
./dev.sh run clang --version | tee "$work/clang.txt"
must_contain "$work/clang.txt" "clang version $clang_major."
./dev.sh run clang-tidy --version | tee "$work/clang-tidy.txt"
must_contain "$work/clang-tidy.txt" "LLVM version $clang_major."
./dev.sh run clang -std=c11 -Wall -Wextra -Werror -g -O1 -fuse-ld=lld \
    -fsanitize=address,undefined -fsanitize-coverage=trace-pc-guard,pc-table,trace-cmp \
    -o "$work/sanitizers" "$work/probe/sanitizers.c"
./dev.sh run "$work/sanitizers"
# The reports name the function, the file and the line only if llvm-symbolizer ran.
must_fail ./dev.sh run "$work/sanitizers" address >"$work/address.txt" 2>&1
must_contain "$work/address.txt" "AddressSanitizer: heap-buffer-overflow"
must_contain "$work/address.txt" "in read_past_end /work/$work/probe/sanitizers.c:"
./dev.sh run "$work/sanitizers" undefined >"$work/undefined.txt" 2>&1
must_contain "$work/undefined.txt" "sanitizers.c:"
must_contain "$work/undefined.txt" "signed integer overflow"

step "fuzzing and Miri on nightly"
./dev.sh fetch "$work/probe/fuzz"
./dev.sh nightly sh -c "cd $work/probe && cargo fuzz run --target x86_64-unknown-linux-gnu probe -- -max_total_time=10"
./dev.sh nightly cargo miri test --manifest-path "$manifest"

step "disk usage"
./dev.sh disk
echo "smoke: all checks passed"
