# Bench

What splicefuzz is compared with, and on what. Nothing here is part of the program or of a release.

- [`speed/`](speed): two small harnesses and a script that measures executions per second. The figures are in [`docs/performance.md`](../docs/performance.md).
- [`cves/`](cves/README.md): known bugs in pinned versions of real libraries, and a script that fetches, builds and runs them.
- `machine.py`: what both scripts write about the machine.

The fuzzers here are AFL++ 5.03c, the libFuzzer of clang 23, and splicefuzz, which is in the measurements of speed. It is not in the bug bench yet.

## The image

Everything runs in the image `splicefuzz-bench`, which is the development image with AFL++ and a few build tools on top. AFL++ is compiled from the commit of its tag `v5.03c`, and the archive is checked against a SHA-256 in [`builder/bench.Dockerfile`](../builder/bench.Dockerfile). It is AGPL-3.0, so it runs as a separate program and nothing of it is copied here ([ADR 0003](../docs/adr/0003-aflpp-as-design-reference.md)). The image is for measurements on this machine and is never published.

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

The second one takes about half an hour: three passes of 50 seconds for each of the six ways and the two harnesses. Every case gets its first pass before any gets its second, so that a change in the load of the machine reaches all of them. `--help` lists the rest, and names after the options run only those. Choose a CPU that nothing else uses, and look at the thread that shares its core too.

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

**To add an engine,** write an entry in `ENGINES` of `bench.py`, with its compiler, its flags and what it links, and a function in `RUNNERS`. The builds of the targets do not change. splicefuzz goes there.

**To add a target,** make a directory with:

- `cve.toml`: the project, the commit, what to download with its SHA-256, the bugs with the error and the functions that the report has to show, and the seed;
- `build.sh`: how the library and the harness are built, with `CC`, `CXX`, `CFLAGS`, `CXXFLAGS`, `CPPFLAGS` and `LINK`, which the engine sets, to `$OUT/target`;
- the harness, if it is ours or if its license lets us copy it. Then it is named in [`cves/THIRD-PARTY.md`](cves/THIRD-PARTY.md).

## What stays out of the repository

The code of the libraries, corpora, inputs that crash, and everything compiled stay in the volume. `cargo xtask binaries` fails if a file of the repository is a compiled program.

`./dev.sh clean` and `./dev.sh clean --all` leave the volume alone, and the second one says so. `./dev.sh clean --bench` removes it, with the image.
