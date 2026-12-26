#!/bin/sh
# @file run.sh
# @brief Runs the fuzz targets for a fixed time each. Those of the parsers
#        start from the fixtures of their tests. Run it in the nightly image:
#        ./dev.sh nightly sh fuzz/run.sh <seconds> [target...]
# @author Santiago Caicedo
# @date 2026-12-25
# @since 0.1.0
# @copyright Apache-2.0
set -eu

fuzz=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# The prebuilt cargo-fuzz is a musl binary and would take its own target.
triple=x86_64-unknown-linux-gnu

# Prints the usage and stops.
usage() {
    echo "usage: run.sh <seconds> [target...]" >&2
    exit 2
}

[ $# -ge 1 ] || usage
seconds=$1
shift
case $seconds in
    '' | *[!0-9]*) usage ;;
esac
# libFuzzer reads 0 as no limit.
[ "$seconds" -gt 0 ] || usage
[ $# -gt 0 ] || set -- asan_report coverage_map lineage_record mutation_replay

log=$(mktemp)
trap 'rm -f "$log"' EXIT
trap 'exit 1' HUP INT TERM

failed=
for target in "$@"; do
    case $target in
        asan_report)
            seeds=$fuzz/../crates/splicefuzz-triage/tests/fixtures/asan
            dictionary=$fuzz/dictionaries/asan.dict
            # The longest fixture has 30 KiB.
            max_len=40000
            ;;
        coverage_map)
            # Binary too. The longest map has 255 positions, so there is room for
            # several traces of it.
            seeds=
            dictionary=
            max_len=2000
            ;;
        lineage_record)
            seeds=$fuzz/../crates/splicefuzz-core/tests/fixtures/lineage
            dictionary=$fuzz/dictionaries/lineage.dict
            max_len=2000
            ;;
        mutation_replay)
            # Its input is binary and has no words, and any bytes are a case.
            seeds=
            dictionary=
            max_len=1000
            ;;
        *)
            echo "run.sh: unknown target $target" >&2
            exit 2
            ;;
    esac
    # The seeds are copied every time: a new fixture has to reach a corpus that
    # exists already.
    corpus=$fuzz/corpus/$target
    mkdir -p "$corpus"
    [ -z "$seeds" ] || cp "$seeds"/*.txt "$corpus"
    echo "== $target: ${seconds}s"
    if cargo fuzz run --fuzz-dir "$fuzz" --target "$triple" "$target" "$corpus" -- \
        -max_total_time="$seconds" -max_len="$max_len" ${dictionary:+-dict="$dictionary"} >"$log" 2>&1; then
        grep -E '^#[0-9]+.*cov:' "$log" | tail -n 1
        grep -E '^Done ' "$log"
    else
        tail -n 80 "$log"
        failed="$failed $target"
    fi
done

if [ -n "$failed" ]; then
    echo "run.sh: failed:$failed (reproducers are under fuzz/artifacts/)" >&2
    exit 1
fi
