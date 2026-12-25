# Changelog

All notable changes to splicefuzz are recorded in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `splicefuzz fuzz`, a command that runs a target on random changes of a directory of seeds and saves the inputs that make it crash or hang. It is blind: it does not look at coverage yet, so it only finds bugs that are close to the seeds. The seed of the campaign is always reported, and with a budget in executions the same seed saves the same inputs. SIGINT and SIGTERM end it cleanly. It writes a summary as text or JSON, and a log of the campaign as JSON Lines. The target is not confined.
- `splicefuzz lineage`, a command that rebuilds a saved input from its seed, checks that it equals the stored file, and shows the operations.
- `splicefuzz`, the library, has the functions `fuzz`, `lineage` and `save_new`.
- `splicefuzz-monitor`, a crate that writes the events of a campaign as JSON Lines and has the parts that all JSON outputs share.
- `splicefuzz-core` has a random generator that gives the same values for the same seed in every release (`rng`), with an independent stream for each consumer.
- `splicefuzz-core` describes the mutations of an input as data (`mutation`) and performs them with one strict function, used to mutate and to rebuild. The origin of an input is written as a canonical text record (`lineage`), whose decoder treats it as hostile and is fuzzed.
- `splicefuzz-mutators`, a `no_std` crate with the mutator `Havoc`, which performs a random number of random operations. It implements `Mutator`, a new port of `splicefuzz-engine`.
- `splicefuzz-engine` has the loop of a blind fuzzer, `campaign`. It runs the seeds, mutates them until a budget is spent or a stop is requested, saves a limited number of findings for each way of ending, and tells what happens through events. With a budget in executions the same seed gives the same campaign, and a timeout, which can break that, is reported. It works through ports, so it is tested with a synthetic target.
- `splicefuzz-store`, a crate that reads a directory of seeds as hostile input and keeps the output directory of a campaign: the queue, the crashes, the hangs and the lineage of each input, from which a saved input is rebuilt and compared. A kill leaves no half-written file. It implements the ports `Corpus` and `FindingSink` of the engine. The layout is specified in `docs/output-directory.md`.
- `splicefuzz-os` has open directories that no later change of a path can redirect, and creates files in them that appear whole or not at all, without overwriting (`directory`). It also has a flag that SIGINT and SIGTERM set (`signal`) and random numbers of the system (`random`).

### Changed

- The crate `splicefuzz-sys` is now `splicefuzz-os`. On crates.io a name that ends in `-sys` says that the crate binds a native library, and this one is the part of splicefuzz that talks to the operating system. Nothing else changes: it is still the only crate with `unsafe` code.

## [0.1.0] - 2026-12-25

The first release. splicefuzz runs a program once on an input and says how it ended. It does not fuzz yet, and it does not confine the program it runs.

### Added

- `splicefuzz repro`, a command that runs a target once and gives a typed verdict: completed with an exit code, crashed with a signal, or timed out. It reads the AddressSanitizer report that the target left and warns when the report and the verdict do not agree. The target gets a deadline, a process group, an environment with only what it was given, and an input it cannot change. It writes text or JSON (`--format json`), escapes every byte that comes from the target, and has documented exit codes.
- `splicefuzz doctor`, a command that says what the host offers: kernel, limits, core dumps, namespaces, Landlock, clang and its sanitizers. The layers of confinement are reported and not used yet.
- `splicefuzz-triage`, a `no_std` parser of AddressSanitizer reports that treats them as hostile text, with limits on everything it keeps. It is fuzzed.
- `splicefuzz`, the library behind the commands, and the crates under it: `splicefuzz-core` and `splicefuzz-engine`, which are `no_std`; `splicefuzz-exec`, which runs the target; and `splicefuzz-sys`, the only one with `unsafe` code, all of it listed in `docs/unsafe.md`.
- A static binary for Linux on x86-64. The archive has a CycloneDX bill of materials and signed provenance, and the build is reproducible.

[Unreleased]: https://github.com/santyxswc/splicefuzz/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.1.0
