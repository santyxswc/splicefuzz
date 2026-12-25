# splicefuzz

**English** | [Español](README.es.md)

A coverage-guided grey-box fuzzer for C and C++ programs on Linux, with its engine written from scratch in Rust. It is designed to run a program with many mutated inputs, keep the ones that reach new code, and group the crashes it finds by cause.

The name comes from splicing, the mutation that joins the beginning of one input to the end of another.

## Status

**splicefuzz 0.2.0 is a blind fuzzer whose campaigns can be repeated exactly.** Nothing guides it yet: it does not look at which code an input reaches, so it finds only the bugs that random changes of the seeds run into. Coverage is the next version. What works today:

- `splicefuzz fuzz` runs a program on random changes of some seeds and saves the inputs that make it crash or hang. The same seed and the same number of executions save the same inputs, byte by byte, if the program depends only on its input and nothing times out ([`docs/reproducibility.md`](docs/reproducibility.md)).
- `splicefuzz lineage` rebuilds a saved input from the seed it comes from, and shows each operation.
- `splicefuzz repro` runs a program once on an input, says how it ended (exit code, signal or timeout) and reads the AddressSanitizer report it left.
- `splicefuzz doctor` says what the host offers: kernel, namespaces, Landlock, core dumps, clang and its sanitizers.
- The parser of AddressSanitizer reports is a library of its own, [`splicefuzz-triage`](crates/splicefuzz-triage), which treats the report as hostile text.

**The target is not confined yet.** It can do whatever you can: run only programs you trust, or do it in a disposable machine.

### Try it

Docker is the only requirement. The target is [`planted-overflow.c`](testing/programs/planted-overflow.c), which has a bug on purpose: it copies a line of any length into a block of 16 bytes. The only seed is the word `hello`.

```sh
./dev.sh images stable
./dev.sh fetch
./dev.sh cargo build --release --package splicefuzz-cli
./dev.sh clang -O1 -g -fsanitize=address testing/programs/planted-overflow.c -o target/planted-overflow
./dev.sh sh -c 'mkdir -p target/seeds && echo hello > target/seeds/a'
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/first --seed 7 --budget 3000x --deterministic -- target/planted-overflow @@
```

```text
started    --seed 7, 1 seed in the queue
progress   1000 executions in 4.8 s (206 per second), 8 findings saved, 307 more not saved
progress   2000 executions in 9.1 s (217 per second), 8 findings saved, 622 more not saved
progress   3000 executions in 14.0 s (212 per second), 8 findings saved, 946 more not saved
seed       7
ended      the budget is spent
ran        3000 executions in 14.0 s (212 per second)
findings   8 findings saved, 946 more not saved
  SIGABRT (signal 6): 8 saved, 0 repeated, 946 over the limit
repeat     --seed 7 --budget 3000x
seeds      1 used, 0 skipped
target     /work/target/planted-overflow
output     target/first
```

It takes few executions because the bug is close to the seed: any line of more than 16 bytes triggers it. The 8 inputs are different, and the bug is the same. A campaign with findings ends with the exit code 1.

`repro` runs one of them again, with the names in the report. Its output goes on with the rest of the stack and the whole report:

```sh
./dev.sh target/release/splicefuzz repro --no-core target/first/crashes/id:000005,sig:06 -- target/planted-overflow @@
```

```text
verdict    crashed with SIGABRT (signal 6)
elapsed    22.5 ms
input      target/first/crashes/id:000005,sig:06 (57 bytes)
target     /work/target/planted-overflow
report     AddressSanitizer: heap-buffer-overflow
access     write of 1 byte at 0x7bc40e7e0020
stack
  #0   main /work/testing/programs/planted-overflow.c:27:24
...
```

`lineage` rebuilds it from the seed:

```sh
./dev.sh target/release/splicefuzz lineage target/first/crashes/id:000005,sig:06
```

```text
seed       queue/id:000000
input      crashes/id:000005,sig:06, after 8 operations
  set u32le 0 2147483647
  set u32le 2 2147483648
  delete 3 1
  add u32le 1 -16
  xor-byte 0 cd
  overwrite-copy 1 3 2
  insert-run 2 52 6c
  xor-byte 53 a5
rebuilt    57 bytes, equal to the stored file
```

The same campaign in another directory leaves the same files. Only the log, which has times, and what the target wrote, which has addresses, are left out of the comparison. The summary comes first, and then `diff` finds no difference:

```sh
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/second --seed 7 --budget 3000x --deterministic --quiet -- target/planted-overflow @@
./dev.sh diff -r -x events.jsonl -x diagnostics target/first target/second && echo equal
```

```text
...
equal
```

The output directory of a campaign must not exist, or be empty: to run this again, remove `target/first` and `target/second` with `./dev.sh rm -r`. The values given to the target with `--env` are written in `splicefuzz/parameters` of that directory, so look at it before you share one.

[`docs/cli.md`](docs/cli.md) has every option and exit code, with an example of each output.

### Versions

The decisions the project starts from are in [`docs/adr`](docs/adr/README.md), the threats it has to withstand in [`docs/threat-model.md`](docs/threat-model.md), and the code that exists in [`docs/architecture.md`](docs/architecture.md). Everything beyond 0.2.0 is a design and a plan, described below.

| Version | What it adds |
| --- | --- |
| v0.1.0 | `repro`, which runs a target once and gives a typed verdict; a parser for AddressSanitizer reports; a first `doctor`; and the release pipeline: reproducible build, bill of materials and signed provenance |
| v0.2.0 | `fuzz`, a blind fuzzer whose campaigns can be repeated from their seed, with its own random generator and mutations stored as data; an output directory in which a kill leaves no half-written input; and `lineage`, which rebuilds each saved input from its seed |
| v0.3.0 | Coverage: the runtime in C, `splicefuzz cc`, and `showmap` with file and line |
| v0.4.0 | The forkserver and the persistent mode, with a specified protocol and the first hostile targets |
| v0.5.0 | Scheduling, splice, dictionaries, trimming and corpus minimization, with an ablation table |
| v0.6.0 | Comparisons: operands observed at run time guide the mutations |
| v0.7.0 | Triage: crash groups, severity and CWE, minimization that keeps the same bug, and reports in Markdown, JSON and SARIF |
| v0.8.0 | Confinement of the target and of the engine, resource limits, and campaigns that survive being killed |
| v0.9.0 | The evaluation against AFL++ and libFuzzer, with its raw data, and the table of what stops the fuzzer |
| v1.0.0 | A mode for CI with a GitHub action, and a campaign on real projects |

## Install and verify

Each [release](https://github.com/santyxswc/splicefuzz/releases) has a static binary for Linux on x86-64. It needs no installation and no libraries. With the [GitHub CLI](https://cli.github.com), logged in:

```sh
archive=splicefuzz-0.1.0-x86_64-unknown-linux-musl.tar.gz
gh release download v0.1.0 --repo santyxswc/splicefuzz --pattern "$archive" --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "$archive" --repo santyxswc/splicefuzz \
  --signer-workflow santyxswc/splicefuzz/.github/workflows/build-release.yml
tar -xzf "$archive"
```

`gh attestation verify` fails unless the archive was built by the release workflow of this repository. Next to the binary, `licenses/` has the license files of the third-party crates it is built with. [`docs/supply-chain.md`](docs/supply-chain.md) explains how to verify without a connection, how to check the bill of materials, how to build the same archive yourself, and what these checks do not cover.

## How it is designed

This is the design of 1.0. Of what this paragraph describes, 0.2.0 has the engine without coverage, and it starts a process for each input. `splicefuzz cc` compiles the target with stock clang and links a small runtime in C, which numbers the edges of the program and counts them in shared memory. The engine picks an input from the corpus, mutates it, and runs the target through a forkserver or a persistent loop. If the execution touched an edge, or a range of counts, that had not been seen before, the input joins the corpus. Crashes are confirmed in a clean process, grouped by a signature and reduced to a small input that still triggers the same bug.

- **The target is treated as hostile.** What it writes is read with limits and escaped before it is shown. In 1.0 the process that reads it will have no permission to start the target, the one that starts it will read nothing from it, and the engine will never judge memory that the target can still change ([ADR 0009](docs/adr/0009-target-is-hostile.md)). Today one process does both.
- **The engine cannot look at the clock.** It is built without the standard library, and receives the time and the seed from outside. That is what lets a campaign be repeated ([ADR 0007](docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md)).
- **`unsafe` lives in one crate**, and [every block is listed](docs/unsafe.md) with the reason why it is correct.
- **Each edge will have its own byte.** The map will have the size the program needs, so that there are no collisions and a small program does not pay for a large map ([ADR 0005](docs/adr/0005-numbered-guards-and-exact-map.md)).
- **Linux first, with the seams for other systems left open** ([ADR 0010](docs/adr/0010-one-platform-now-seams-for-the-others.md)).

## How it differs from other fuzzers

It does not aim to beat them. For finding bugs in production today, use one of these:

- **[AFL++](https://github.com/AFLplusplus/AFLplusplus)** is the reference. It supports many more kinds of target, and has years of use behind it. splicefuzz learns from its design, credits it, and copies none of its code ([ADR 0003](docs/adr/0003-aflpp-as-design-reference.md)).
- **[LibAFL](https://github.com/AFLplusplus/LibAFL)** is a library for building fuzzers in Rust, and the right choice for someone who needs one. splicefuzz writes its own engine because the engine is what it studies ([ADR 0002](docs/adr/0002-own-engine-instead-of-libafl.md)).
- **[libFuzzer](https://llvm.org/docs/LibFuzzer.html)** ships with clang and runs inside the process of the target. splicefuzz is meant to accept the same harnesses and to keep the fuzzer in another process.

What this project wants to contribute is a set of measurements: how much each mechanism is worth when it is switched off, which obstacles stop the fuzzer, and how far it is from AFL++ and why.

These are goals for 1.0. None of them has been reached or measured yet.

| Goal | Threshold |
| --- | --- |
| O1. Speed | On one core, with the same targets and machine: at least 80 % of the executions per second of AFL++ with the forkserver, and at least 50 % in persistent mode |
| O2. Coverage | After 6 hours, with 10 repetitions on five targets from FuzzBench: a median of at least 85 % of the coverage of AFL++ in four of the five, measured on a neutral binary |
| O3. Real bugs | At least three out of four known CVEs in pinned versions, each found in more than half of 10 one-hour repetitions, with the time of AFL++ next to it. Every planted bug found in 10 of 10, within its budget |
| O4. Triage | No crash group mixes two bugs. Each bug falls into three groups at most, with a median of one. Minimization never moves an input to another group |

If a goal is not met, the real number will be published with its explanation. The targets will not be changed to make it fit.

## What 1.0 will not do

No Windows, macOS or arm64. No binaries without source code, and no targets in languages other than C and C++. No full terminal interface, no compatibility with binaries built for AFL++, and no exchange of inputs between instances. No detection of uninitialized memory or leaks. The complete list, with the reasons, is in [ADR 0001](docs/adr/0001-scope-of-1-0.md).

The confinement of the target will be defense in depth, not a proven boundary. The severity of a crash will be a heuristic, not a proof that it can be exploited.

## Contributing and security

Bugs, questions and feature requests go to the [issue tracker](https://github.com/santyxswc/splicefuzz/issues); [`CONTRIBUTING.md`](CONTRIBUTING.md#reporting-bugs) says what to include, and describes how changes are made. Vulnerabilities are reported in private, as described in [`SECURITY.md`](SECURITY.md). Changes between versions are in [`CHANGELOG.md`](CHANGELOG.md).

## Responsible use

Fuzz only software you are authorised to test, on your own machine and never against services of others. Report what you find in third-party software to its maintainers in private before publishing it. Accessing systems without permission is a crime in most places; in Colombia, Ley 1273 de 2009.

## License

[Apache-2.0](LICENSE).
