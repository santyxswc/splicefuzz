# splicefuzz

**English** | [Español](README.es.md)

A coverage-guided grey-box fuzzer for C and C++ programs on Linux, with its engine written from scratch in Rust. It is designed to run a program with many mutated inputs, keep the ones that reach new code, and group the crashes it finds by cause.

The name comes from splicing, the mutation that joins the beginning of one input to the end of another.

## Status

**There is no fuzzer here yet.** Nothing has been released. What works today, from source:

- `splicefuzz repro` runs a program once on an input, says how it ended (exit code, signal or timeout) and reads the AddressSanitizer report it left.
- `splicefuzz doctor` says what the host offers: kernel, namespaces, Landlock, core dumps, clang and its sanitizers.
- The parser of AddressSanitizer reports is a library of its own, [`splicefuzz-triage`](crates/splicefuzz-triage), which treats the report as hostile text.

The target is not confined yet: run only programs you trust, or do it in a disposable machine. Docker is the only requirement to try it:

```sh
./dev.sh images stable
./dev.sh fetch
./dev.sh clang -g -fsanitize=address testing/programs/heap-overflow.c -o target/heap-overflow
./dev.sh cargo run --quiet --package splicefuzz-cli -- repro --no-core README.md -- target/heap-overflow
./dev.sh cargo run --quiet --package splicefuzz-cli -- doctor
```

`repro` exits with 0 if the run is not a finding, 1 if the target crashed or timed out, 2 if the arguments or the input were refused, 3 if the target cannot be executed, and 4 if the system failed or the verdict cannot be trusted. [`docs/cli.md`](docs/cli.md) has every option and an example of each output.

The decisions the project starts from are in [`docs/adr`](docs/adr/README.md), and the threats it has to withstand in [`docs/threat-model.md`](docs/threat-model.md). Everything below describes the design and the plan.

| Version | What it is planned to add |
| --- | --- |
| v0.1.0 | `repro`, which runs a target once and gives a typed verdict; a parser for AddressSanitizer reports; a first `doctor`; and the release pipeline, with a bill of materials and signed provenance |
| v0.2.0 | A blind fuzzer that is reproducible: own random generator, mutations stored as data, and the lineage of every input |
| v0.3.0 | Coverage: the runtime in C, `splicefuzz cc`, and `showmap` with file and line |
| v0.4.0 | The forkserver and the persistent mode, with a specified protocol and the first hostile targets |
| v0.5.0 | Scheduling, splice, dictionaries, trimming and corpus minimization, with an ablation table |
| v0.6.0 | Comparisons: operands observed at run time guide the mutations |
| v0.7.0 | Triage: crash groups, severity and CWE, minimization that keeps the same bug, and reports in Markdown, JSON and SARIF |
| v0.8.0 | Confinement of the target and of the engine, resource limits, and campaigns that survive being killed |
| v0.9.0 | The evaluation against AFL++ and libFuzzer, with its raw data, and the table of what stops the fuzzer |
| v1.0.0 | A mode for CI with a GitHub action, a reproducible build, and a campaign on real projects |

## How it is designed

`splicefuzz cc` compiles the target with stock clang and links a small runtime in C, which numbers the edges of the program and counts them in shared memory. The engine picks an input from the corpus, mutates it, and runs the target through a forkserver or a persistent loop. If the execution touched an edge, or a range of counts, that had not been seen before, the input joins the corpus. Crashes are confirmed in a clean process, grouped by a signature and reduced to a small input that still triggers the same bug.

- **The target is treated as hostile.** The process that reads what the target writes has no permission to start it, and the one that starts it reads nothing from it. The engine never judges memory that the target can still change ([ADR 0009](docs/adr/0009-target-is-hostile.md)).
- **The engine cannot look at the clock.** It is built without the standard library, and receives time and randomness from outside. In deterministic mode, the same seed is meant to give the same corpus ([ADR 0007](docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md)).
- **`unsafe` lives in one crate**, and every block will be listed with the reason why it is correct.
- **Each edge has its own byte.** The map has the size the program needs, so there are no collisions and a small program does not pay for a large map ([ADR 0005](docs/adr/0005-numbered-guards-and-exact-map.md)).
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

[`CONTRIBUTING.md`](CONTRIBUTING.md) describes how changes are made. Vulnerabilities are reported in private, as described in [`SECURITY.md`](SECURITY.md).

## Responsible use

Fuzz only software you are authorised to test, on your own machine and never against services of others. Report what you find in third-party software to its maintainers in private before publishing it. Accessing systems without permission is a crime in most places; in Colombia, Ley 1273 de 2009.

## License

[Apache-2.0](LICENSE).
