#!/bin/sh
# @file run.sh
# @brief Runs the fuzz targets for a fixed time each. Those of the parsers
#        start from the fixtures of their tests. Run it in the nightly image:
#        ./dev.sh nightly sh fuzz/run.sh [--kept DIR] <seconds> [target...]
#        With --list it prints the names of the targets, and needs no image.
# @author Santiago Caicedo
# @date 2026-12-25
# @since 0.1.0
# @copyright Apache-2.0
set -eu

fuzz=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# The prebuilt cargo-fuzz is a musl binary and would take its own target.
triple=x86_64-unknown-linux-gnu
# Most inputs of an earlier run that are taken. A corpus has some thousands.
most_kept=20000

# Prints the usage and stops.
usage() {
    echo "usage: run.sh [--kept DIR] <seconds> [target...] | --list" >&2
    exit 2
}

# Prints the name of every target. Each file is one, so none is forgotten.
targets() {
    for file in "$fuzz"/fuzz_targets/*.rs; do
        basename "$file" .rs
    done
}

# Adds the inputs that an earlier run kept to the corpus. They can come from
# anywhere, so only what libFuzzer writes is taken: files, no links, with a hash as
# their name and not larger than an input can be. They are only read by the target.
#
# $1: the directory with them
# $2: the corpus
# $3: the most bytes of one
admit() {
    [ -d "$1" ] || { echo "kept: none"; return 0; }
    find "$1" -maxdepth 1 -type f -size "-$(($3 + 1))c" |
        grep -E '/[0-9a-f]{40}$' | head -n "$most_kept" >"$log" || true
    while IFS= read -r file; do
        cp -- "$file" "$2/"
    done <"$log"
    echo "kept: $(wc -l <"$log") inputs of an earlier run"
}

# Replaces the inputs that are kept by the smallest set that covers what the corpus
# does. The seeds that it needs are in it under the names that libFuzzer gives them.
#
# $1: the target
# $2: the corpus
# $3: the directory for them
keep() {
    # The ones of before stay until the new set is complete.
    rm -rf "$3.new"
    mkdir -p "$3.new"
    cargo fuzz run --fuzz-dir "$fuzz" --target "$triple" "$1" "$3.new" "$2" -- \
        -merge=1 -max_len="$max_len" >"$log" 2>&1 || {
        tail -n 80 "$log"
        return 1
    }
    rm -rf "$3"
    mv "$3.new" "$3"
    echo "keeps: $(find "$3" -type f | wc -l) of $(find "$2" -type f | wc -l) inputs"
}

# Turns the text of a fixture of the protocol into its bytes. The format is in
# the README of the fixtures.
#
# $1: the fixture
unhex() {
    perl -ne '
        if (/^length (\d+)$/) { $bytes = "\0" x $1 }
        elsif (/^([0-9a-f]+) ([0-9a-f]+)$/) { substr($bytes, hex($1), length($2) / 2) = pack("H*", $2) }
        else { die "line $. is not one of a fixture\n" }
        END { binmode STDOUT; print $bytes }' "$1"
}

if [ "${1:-}" = --list ]; then
    [ $# -eq 1 ] || usage
    targets
    exit
fi
kept=
if [ "${1:-}" = --kept ]; then
    [ $# -ge 3 ] || usage
    kept=$2
    shift 2
fi
[ $# -ge 1 ] || usage
seconds=$1
shift
case $seconds in
    '' | *[!0-9]*) usage ;;
esac
# libFuzzer reads 0 as no limit.
[ "$seconds" -gt 0 ] || usage
if [ $# -eq 0 ]; then
    # The names are of Rust, so they have no spaces.
    # shellcheck disable=SC2046
    set -- $(targets)
fi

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
        channel)
            # A conversation in which everything is right, so that the fuzzer
            # starts in the middle of one: hello, mode, child, two inputs, end.
            seeds=
            dictionary=
            mkdir -p "$fuzz/corpus/$target"
            printf '\213\377\0\1\2\10\377\0\3\11\377\0\3\11\377\0\4\12\377\0\2' \
                >"$fuzz/corpus/$target/persistent"
            printf '\7\377\0\0\2\10\377\0\12\377\0\2\10\377\0\13\377\0\5' \
                >"$fuzz/corpus/$target/single"
            max_len=1000
            ;;
        checkpoint)
            # A checkpoint as a small campaign writes it, and one with a byte changed. The
            # target makes them itself: the first byte asks for that, two choose one of
            # them, and four are a change.
            seeds=
            dictionary=
            mkdir -p "$fuzz/corpus/$target"
            printf '\1\0\0' >"$fuzz/corpus/$target/first"
            printf '\1\200\0' >"$fuzz/corpus/$target/later"
            printf '\1\200\0\4\3\0\1' >"$fuzz/corpus/$target/changed"
            max_len=400
            ;;
        comparison_log)
            # Two records behind a right header: the numbers 0x42 and 7, of which
            # the first one is a constant, and the strings "GET" and "PUT".
            seeds=
            dictionary=
            mkdir -p "$fuzz/corpus/$target"
            perl -e '
                binmode STDOUT;
                print pack("CS<", 0, 2),
                    pack("QQLCCCCCx7a32a32", 16, 0, 0, 1, 1, 1, 1, 1, "B", "\7"),
                    pack("QQLCCCCCx7a32a32", 32, ~0, 1, 4, 0, 0, 3, 3, "GET", "PUT");
                ' >"$fuzz/corpus/$target/two"
            max_len=2000
            ;;
        coverage_map)
            # Binary too. The longest map has 255 positions, so there is room for
            # several traces of it.
            seeds=
            dictionary=
            max_len=2000
            ;;
        crash_signature)
            # The first byte is how the run ended, and 5 is the signal of a
            # sanitizer. The largest fixtures are of a stack that is exhausted.
            seeds=
            dictionary=$fuzz/dictionaries/asan.dict
            mkdir -p "$fuzz/corpus/$target"
            for tool in asan ubsan; do
                for fixture in "$fuzz"/../crates/splicefuzz-triage/tests/fixtures/"$tool"/*.txt; do
                    { printf '\5' && cat "$fixture"; } \
                        >"$fuzz/corpus/$target/$tool-$(basename "$fixture" .txt)"
                done
            done
            max_len=40000
            ;;
        dictionary)
            # The first byte is the level.
            seeds=
            dictionary=$fuzz/dictionaries/dictionary.dict
            mkdir -p "$fuzz/corpus/$target"
            for fixture in "$fuzz"/../crates/splicefuzz-core/tests/fixtures/dictionary/*.txt; do
                { printf '\1' && cat "$fixture"; } \
                    >"$fuzz/corpus/$target/$(basename "$fixture" .txt)"
            done
            # The target refuses a text of more than 300 bytes.
            max_len=400
            ;;
        favored_set)
            # Binary too. A step has at most 42 bytes, so there is room for many
            # entries.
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
        protocol)
            # The fixtures are written as text and are read as bytes.
            seeds=
            dictionary=
            for fixture in "$fuzz"/../crates/splicefuzz-proto/tests/fixtures/*.txt; do
                mkdir -p "$fuzz/corpus/$target"
                unhex "$fixture" >"$fuzz/corpus/$target/$(basename "$fixture" .txt)"
            done
            # The table of the fixture has 4624 bytes.
            max_len=6000
            ;;
        symbols)
            # Two answers in the form of the symbolizer. The first byte is the
            # number of addresses.
            seeds=
            dictionary=
            mkdir -p "$fuzz/corpus/$target"
            printf '\0020x0\nmain\n/src/a.c:3:24\n\n0x10\nin\na.c:1:2\nout\na.c:9:0\n\n' \
                >"$fuzz/corpus/$target/inlined"
            printf '\0010x0\n??\n??:0:0\n\n' >"$fuzz/corpus/$target/unknown"
            max_len=1000
            ;;
        ubsan_report)
            seeds=$fuzz/../crates/splicefuzz-triage/tests/fixtures/ubsan
            dictionary=$fuzz/dictionaries/ubsan.dict
            # The longest fixture has 27 KiB, and most have less than 2.
            max_len=28000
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
    [ -z "$kept" ] || admit "$kept/$target" "$corpus" "$max_len"
    if cargo fuzz run --fuzz-dir "$fuzz" --target "$triple" "$target" "$corpus" -- \
        -max_total_time="$seconds" -max_len="$max_len" ${dictionary:+-dict="$dictionary"} >"$log" 2>&1; then
        grep -E '^#[0-9]+.*cov:' "$log" | tail -n 1
        grep -E '^Done ' "$log"
    else
        tail -n 80 "$log"
        failed="$failed $target"
    fi
    # Also after a failure: the input that made it fail is not in the corpus.
    [ -z "$kept" ] || keep "$target" "$corpus" "$kept/$target" || failed="$failed $target(corpus)"
done

if [ -n "$failed" ]; then
    echo "run.sh: failed:$failed (reproducers are under fuzz/artifacts/)" >&2
    exit 1
fi
