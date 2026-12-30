#!/bin/sh
# @file smoke-bench.sh
# @brief Smoke test of the bench image through dev.sh: isolation, AFL++,
#        libFuzzer and splicefuzz, the ablation, one bug of the bench found by
#        the first two, the arithmetic of the evaluation, the roadblocks with
#        the other fuzzers, and the triage next to CASR.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0
set -eu

cd -- "$(dirname -- "$0")/.."

# Announces one step.
step() {
    printf '\n== %s\n' "$*"
}

# Fails when the given command succeeds.
must_fail() {
    if "$@"; then
        echo "smoke-bench: expected to fail: $*" >&2
        exit 1
    fi
}

# Runs the bug bench on its smallest target.
bugs() {
    ./dev.sh bench bench/cves/bench.py "$@"
}

step "isolation: no network, read-only root, caller's uid"
must_fail ./dev.sh bench curl -sS -m 5 https://example.com
must_fail ./dev.sh bench touch /probe
[ "$(./dev.sh bench id -u | tr -d '\r')" = "$(id -u)" ]

step "the same clang as the development image, and the pinned AFL++"
[ "$(./dev.sh run clang --version)" = "$(./dev.sh bench clang --version)" ]
./dev.sh bench sh -c 'afl-fuzz -h 2>&1 | grep -F "++5.05c"'

step "AFL++, libFuzzer and splicefuzz run every small target"
./dev.sh fetch
./dev.sh cargo build --release --locked --target x86_64-unknown-linux-musl \
    --package splicefuzz-cli
./dev.sh bench bench/speed/measure.py --cpu 0 --seconds 2 --passes 1

step "both find the bug of cJSON, from sources fetched by checksum"
./dev.sh bench-fetch cjson
for engine in libfuzzer aflpp; do
    bugs build "$engine" cjson
    bugs run "$engine" cjson --cpu 0 --limit 60 --trial --require-all
done

step "the ablation: its statistics, a library built by splicefuzz, one campaign"
./dev.sh bench python3 -B bench/test_stats.py
bugs build splicefuzz cjson
./dev.sh bench sh -c 'bench/ablation/ablation.py run --cpus 0 --seeds 1 --only base \
    --output /tmp/ablation.json two-halves && bench/ablation/ablation.py table /tmp/ablation.json'

step "the evaluation: its arithmetic, and what its protocol costs"
./dev.sh bench python3 -B bench/eval/test_eval.py
./dev.sh bench bench/eval/eval.py cost

step "the roadblocks: what is read from each fuzzer, and a trial"
./dev.sh bench python3 -B bench/roadblocks/test_roadblocks.py
./dev.sh bench sh -c 'bench/roadblocks/roadblocks.py run --trial --cpus 0 \
    --output /tmp/roadblocks.json && bench/roadblocks/roadblocks.py table /tmp/roadblocks.json'

step "the triage: its arithmetic, and a trial with the pinned CASR on two targets"
./dev.sh bench python3 -B bench/triage/test_agreement.py
bugs build splicefuzz-fixed cjson
./dev.sh bench sh -c 'bench/triage/triage.py campaigns --trial --cpus 0 cjson neighbours &&
    bench/triage/triage.py measure --trial --cpus 0 --output /tmp/triage.json cjson neighbours &&
    bench/triage/triage.py tables /tmp/triage.json'

echo "smoke-bench: all checks passed"
