#!/bin/sh
# @file limits.sh
# @brief Builds splicefuzz with other limits for the values that are everywhere.
# @details Runs in the development container: ./dev.sh sh bench/ablation/limits.sh
#          It changes a copy of the sources, and leaves one program for each limit in
#          target/limits/, where ablation.py looks for them.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.6.0
# @copyright Apache-2.0

set -eu

cd "$(dirname "$0")/../.."
output=$PWD/target/limits
copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
tar -cf - --exclude=./target --exclude=./.git . | tar -xf - -C "$copy"

stage=$copy/crates/splicefuzz-mutators/src/input_to_state.rs
original=$copy/original.rs
cp "$stage" "$original"
for trivial in 0 128; do
    sed "s/^            trivial_inputs: [0-9]*,\$/            trivial_inputs: $trivial,/" \
        "$original" >"$stage"
    if cmp -s "$original" "$stage"; then
        echo "limits: the limit is not where it was, or it is $trivial already" >&2
        exit 1
    fi
    (cd "$copy" && CARGO_TARGET_DIR="$output/build" cargo build --release --locked \
        --target x86_64-unknown-linux-musl --package splicefuzz-cli)
    mkdir -p "$output/trivial-$trivial"
    cp "$output/build/x86_64-unknown-linux-musl/release/splicefuzz" "$output/trivial-$trivial/"
done
rm -rf "$output/build"
