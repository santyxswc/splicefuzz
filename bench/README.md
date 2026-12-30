# Bench

What splicefuzz is compared with, and on what. Nothing here is part of the program or of a release.

- [`speed/`](speed): two small harnesses and a script that measures executions per second. The figures are in [`docs/performance.md`](../docs/performance.md).
- [`cves/`](cves/README.md): known bugs in pinned versions of real libraries, and a script that fetches, builds and runs them.
- [`ablation/`](ablation): splicefuzz against itself, with one thing changed at a time, on the roadblocks and on four of the libraries of `cves/`. The table is in [`docs/ablation.md`](../docs/ablation.md).
- [`eval/`](eval): splicefuzz next to AFL++ and libFuzzer, on five libraries of FuzzBench and on the bugs of `cves/`, by a protocol that was written first. It is explained in [`docs/evaluation.md`](../docs/evaluation.md).
- [`roadblocks/`](roadblocks): AFL++ and libFuzzer on the roadblocks of `targets/`, counted in executions. What came out is in [`docs/roadblocks.md`](../docs/roadblocks.md#next-to-afl-and-libfuzzer).
- [`triage/`](triage/README.md): how good the groups of `splicefuzz triage` are, on bugs whose truth is known, next to CASR. The tables are in [`docs/triage.md`](../docs/triage.md#how-good-the-grouping-is).
- `machine.py`: what the scripts write about the machine.
- `stats.py`: the statistics of the ablation and of the evaluation, with their tests in `test_stats.py`.

The fuzzers here are AFL++ 5.05c, the libFuzzer of clang 23, and splicefuzz. The evaluation runs libFuzzer in its fork mode, with the flags of FuzzBench; the pilot of `cves/` started it again after each crash. `cves/` builds its libraries for splicefuzz too, which the ablation and the evaluation use, and does not run it on them itself.

**The older measurements were made with AFL++ 5.03c**, which the image had until 0.8.0: the ones of [the speed](../docs/performance.md) and the [pilot of the bugs](cves/README.md). They were not made again. The ablation and the triage do not run AFL++.

## The image

Everything runs in the image `splicefuzz-bench`, which is the development image with AFL++, CASR and a few build tools on top. AFL++ is compiled from the commit of its tag `v5.05c`, and the archive is checked against a SHA-256 in [`builder/bench.Dockerfile`](../builder/bench.Dockerfile). It is AGPL-3.0, so it runs as a separate program and nothing of it is copied here ([ADR 0003](../docs/adr/0003-aflpp-as-design-reference.md)).

[CASR](https://github.com/ispras/casr) 2.13.1 is what the triage is compared with. It is the program that its project releases, checked against a SHA-256 in the same file. It is Apache-2.0, and its license is next to it in the image. Only `casr-san`, `casr-ubsan` and `casr-cluster` are installed, which add about 10 MB. It runs as a separate program too, and nothing of it is copied or linked. The image has no GDB, so CASR can only be asked about crashes with a report of a sanitizer.

The image is for measurements on this machine and is never published.

```sh
./dev.sh images stable bench    # the second one takes a minute or two and adds little to the first
builder/smoke-bench.sh          # checks it, in about a minute
```

`./dev.sh bench CMD...` runs a command in it, without network and with the other rules of the development container. The volume `splicefuzz-bench` is at `/bench` there. It has the sources, the builds and the runs, and all the checkouts share it.

## Speed

```sh
./dev.sh cargo build --release --locked --target x86_64-unknown-linux-musl --package splicefuzz-cli
./dev.sh bench bench/speed/measure.py --cpu 6 --output bench/speed/results/DATE.json
```

splicefuzz is not in the image, so that the image does not depend on the checkout. The first command builds it in the volume of the checkout, which the container of the bench also has. It is a static program with musl, as in a release.

The second one takes about an hour: three passes of 50 seconds for each of the ten ways and the two harnesses. Every case gets its first pass before any gets its second, so that a change in the load of the machine reaches all of them. `--help` lists the rest, and names after the options run only those. Choose a CPU that nothing else uses, and look at the thread that shares its core too.

The ways that end in `-cmp` are built with `splicefuzz cc --cmp`, and the ones in `-cmp-unused` too, but the campaign does not ask what is compared. `--targets return,parse,libxml2` adds a library, which has to be [built before](#bugs) for `aflpp`, `splicefuzz` and `splicefuzz-cmp`.

**What the comparison log costs** without a campaign has a script of its own, where every input is asked. It needs one more program, an example that runs an executor without a campaign, and the sources of the libraries, as for [the bugs](#bugs):

```sh
./dev.sh cargo build --release --locked --target x86_64-unknown-linux-musl \
    --package splicefuzz-exec --example comparisons
./dev.sh bench bench/speed/comparisons.py speed --cpu 6 --output bench/speed/results/DATE-comparisons.json
./dev.sh bench bench/speed/comparisons.py count --output bench/speed/results/DATE-comparisons-count.json
```

`speed` measures three builds of each target. `count` says how many comparisons the inputs of four libraries make, and how many of them the log has no room for. `bounds` says what lower limits of the log would lose, from logs that lose hardly anything:

```sh
./dev.sh bench bench/speed/comparisons.py bounds --output bench/speed/results/DATE-comparisons-bounds.json
```

It needs a program with raised limits, and stops without them: set `LOG_RECORDS` to 32768, `LOG_SITES` to 16384, and `LOG_SITE_RECORDS` and `LOG_SWITCH_RECORDS` to 1024 in `crates/splicefuzz-proto/src/layout.rs`, run `./dev.sh cargo xtask proto-header`, and build the two programs again. Afterwards undo that change, write the header and build once more.

All of them build the libraries in the container and leave nothing in the volume.

**To add a way of running a target,** write one more entry in `ENGINES` of `measure.py`: how the harness is compiled, and a function that runs one pass and returns the rate and the executions.

## Bugs

```sh
./dev.sh bench-fetch                                         # the only step with network: 12 MB
./dev.sh bench bench/cves/bench.py build libfuzzer           # a few minutes for each engine
./dev.sh bench bench/cves/bench.py build aflpp
./dev.sh bench bench/cves/bench.py run aflpp md4c --cpu 5    # 30 minutes at most for each target
./dev.sh bench bench/cves/bench.py collect bench/cves/results/DATE.json
```

Without names, each command takes all the targets. A run ends when it has found every bug that the description of the target names, or at the limit. OpenSSL is most of the time of a build.

**To add an engine,** write an entry in `ENGINES` of `bench.py`, with its compiler, its flags and what it links, and a function in `RUNNERS`. The builds of the targets do not change.

**To add a target,** make a directory with:

- `cve.toml`: the project, the commit, what to download with its SHA-256, the bugs with the error and the functions that the report has to show, and the seed;
- `build.sh`: how the library and the harness are built, with `CC`, `CXX`, `CFLAGS`, `CXXFLAGS`, `CPPFLAGS` and `LINK`, which the engine sets, to `$OUT/target`;
- the harness, if it is ours or if its license lets us copy it. Then it is named in [`cves/THIRD-PARTY.md`](cves/THIRD-PARTY.md).

**To build the libraries for splicefuzz,** build the program first, as for [the speed](#speed), and then give the name `splicefuzz` as the engine, or `splicefuzz-cmp` for a build that can say what it compares:

```sh
./dev.sh bench bench/cves/bench.py build splicefuzz c-ares md4c oniguruma libxml2
./dev.sh bench bench/cves/bench.py build splicefuzz-cmp c-ares md4c oniguruma libxml2
```

It takes the place of the compiler under its names `splicefuzz-cc` and `splicefuzz-c++`, as in [any build system](../docs/cli.md#in-a-build-system). There is no function for it in `RUNNERS`: [the evaluation](#evaluation) runs it next to the others.

## Ablation

It needs the program and the four libraries that the two sections above build:

```sh
./dev.sh bench python3 -B bench/test_stats.py       # the statistics, against values worked by hand
./dev.sh bench bench/ablation/ablation.py run --cpus 4,5,6,7 --output bench/ablation/results/DATE.json
./dev.sh bench bench/ablation/ablation.py table bench/ablation/results/DATE.json
```

The second one runs 800 campaigns, one at a time on each of the CPUs, which takes some hours. The results are written after each campaign. If it is stopped, the same command runs those that are missing. Names of targets, `--only CONFIGURATION` and `--seeds 1-3` run a part of it. The third one prints the tables of the document.

**There are two more suites.** `comparisons` is about what a target compares, on all the roadblocks and the four libraries, and needs the builds of `splicefuzz-cmp` too. `limits` is about how many inputs of that stage may come from values that are everywhere. It needs two more programs, which `limits.sh` builds from a copy of the sources:

```sh
./dev.sh bench bench/ablation/ablation.py run --suite comparisons --cpus 4,5,6,7 \
    --output bench/ablation/results/DATE-comparisons.json
./dev.sh sh bench/ablation/limits.sh
./dev.sh bench bench/ablation/ablation.py run --suite limits --cpus 4,5,6,7 \
    --output bench/ablation/results/DATE-limits.json
```

`table` prints the tables of any of them.

**To add a configuration,** write an entry in `SWITCHES` or `COMPARISONS` of `ablation.py`. **To add a target,** write its budget in `BUDGETS` or its name in `COMPARED`: the name is the one of a roadblock or of a directory of `cves/`.

## Evaluation

[`docs/evaluation.md`](../docs/evaluation.md) says what is measured and why. [`eval/protocol.toml`](eval/protocol.toml) decides everything, and the scripts only follow it.

**The protocol is not changed after a run.** Every record has its hash, and the scripts refuse to go on with, or to report, runs of another one. A new measurement is a new file.

```sh
./dev.sh bench-fetch --eval                    # the only step with network
./dev.sh bench bench/eval/eval.py build        # every target for every fuzzer, and the neutral programs
./dev.sh bench bench/eval/eval.py cost         # what each level costs in hours of a core
```

splicefuzz is not built here. It is the archive of the release, checked against the hash of the protocol.

**To run a level,** give the container more than it has by default. The fuzzers write to its `/tmp`, which is in its memory. The level `main` takes 8.5 days on six cores, so detach it:

```sh
SPLICEFUZZ_CPUS=10 SPLICEFUZZ_MEMORY=24g SPLICEFUZZ_TMP=6g \
    nohup ./dev.sh bench bench/eval/eval.py run main --cores 2-7 >main.log 2>&1 &
```

Fewer `--cores` need less of all three: a CPU for each core and four for the harness, which refuses to run with less. With other than six cores the groups are divided in another way. The level `disk` writes in the volume and not in `/tmp`. `--batches 1-3` does only those repetitions. To stop it, send SIGTERM to its container (`docker stop`). The same command goes on. What was running is done again from its start, and its record says so. The runs of a level can be done on several days.

**The coverage is measured afterwards,** on any cores and at any time:

```sh
./dev.sh bench bench/eval/eval.py replay main --cores 2-4
./dev.sh bench bench/eval/eval.py collect main bench/eval/results/DATE-main.json
./dev.sh bench bench/eval/eval.py report bench/eval/results/DATE-*.json --document docs/evaluation.md
```

The level `bugs` needs no `replay`. `report` takes one file for each level, refuses records that other scripts or other builds made unless it has `--mixed`, and fills the places of the document. The ones of a level that it was not given say "not measured yet". Every table has the number of repetitions, and one with fewer than planned stands out.

**To try the scripts,** write `--trial` after `eval.py` in each command. It uses `trial.toml`: minutes, other seeds, and a place of its own in the volume. Its numbers are no result, and `report` refuses to write them into the document.

```sh
./dev.sh bench python3 -B bench/eval/test_eval.py     # what the scripts compute
```

What it leaves is in `/bench/eval` of the volume. Each run has a directory with its record, the log of the fuzzer, and an archive with the new inputs of each quarter of an hour. `crashes.tar.xz` has the inputs that crashed or hung in a level of coverage. How much that is depends on what the fuzzers find, so look at it after the first batch: `./dev.sh bench du -sh /bench/eval`.

## Roadblocks

```sh
./dev.sh bench bench/roadblocks/roadblocks.py run --cpus 5,6,7 --output bench/roadblocks/results/DATE.json
./dev.sh bench bench/roadblocks/roadblocks.py table bench/roadblocks/results/DATE.json
```

The first command compiles the eleven programs for each fuzzer in the container, and runs ten campaigns of each kind, one at a time on each CPU. It takes about seven minutes on three. The same command goes on with a file that is not complete, if the protocol and the scripts are the same. The second one prints the tables, and what was expected next to what came out. splicefuzz is not run here: its numbers come from [its own tests](../docs/roadblocks.md).

- `protocol.toml`: the versions, the command lines, the budgets, how each fuzzer counts, and the expectations, which were written before the campaigns.
- `harness.c`: makes a target of libFuzzer from a program with a `main`.
- `as-it-is.h`: takes back a macro that the compiler of AFL++ defines in every program, and that turns a checksum off.
- `looks.py`: more campaigns with one thing changed, which were chosen after the results were seen, to explain them. It takes about six minutes.
- `results/`: every campaign, with its seed and its first crash. The inputs that crash are not kept.

**To try the scripts,** add `--trial`: it runs one roadblock with another seed.

```sh
./dev.sh bench python3 -B bench/roadblocks/test_roadblocks.py    # also that the document has these numbers
```

## Triage

[`triage/README.md`](triage/README.md) has the commands. It needs the libraries built as `splicefuzz` and as `splicefuzz-fixed`, which is the same code linked to run at a fixed address.

## What stays out of the repository

The code of the libraries, corpora, inputs that crash, and everything compiled stay in the volume. `cargo xtask binaries` fails if a file of the repository is a compiled program.

`./dev.sh clean` and `./dev.sh clean --all` leave the volume alone, and the second one says so. `./dev.sh clean --bench` removes it, with the image.
