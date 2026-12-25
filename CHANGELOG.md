# Changelog

All notable changes to splicefuzz are recorded in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-25

splicefuzz can fuzz now. It is a blind fuzzer: nothing guides it by coverage yet, so it only finds bugs that are close to the seeds. Its campaigns can be repeated from their seed. The target is still not confined.

### Added

- `splicefuzz fuzz`, a command that runs a target on random changes of a directory of seeds and saves the inputs that make it crash or hang. The budget is a number of executions or a time, and SIGINT and SIGTERM end the campaign cleanly. It saves up to 8 inputs for each way of ending, or as many as `--max-findings` says, and counts the rest. It writes a summary as text or JSON, and a log as JSON Lines.
- Campaigns that repeat. The seed is always reported, and with it and the same number of executions the same version saves the same inputs under the same names, if the target depends only on its input. A timeout can break that, and is reported. `docs/reproducibility.md` says how to check it and where it ends.
- `splicefuzz lineage`, a command that rebuilds a saved input from the seed it comes from, checks that it equals the stored file, and shows the operations.
- An output directory with the layout of AFL for the queue, the crashes and the hangs, specified in `docs/output-directory.md`. A campaign that is killed leaves no half-written input, nothing is overwritten and no link is followed. The values given with `--env` are written in it.
- `splicefuzz`, the library, has the functions `fuzz`, `lineage` and `save_new`.
- `splicefuzz-engine` has the loop of a blind fuzzer, `campaign`, and the ports it works through, so it can be used with a target that is not a process.
- `splicefuzz-core` has a random generator that gives the same values for the same seed in every release (`rng`), the mutations of an input as data (`mutation`), and the text record that says where an input comes from (`lineage`). The decoder of the record treats it as hostile and is fuzzed.
- `splicefuzz-mutators`, a new `no_std` crate with the mutator `Havoc`, which performs a random number of random operations and records them.
- `splicefuzz-store`, a new crate that reads a directory of seeds as hostile input, and writes and reads the output directory.
- `splicefuzz-monitor`, a new crate that writes the events of a campaign as JSON Lines.
- `splicefuzz-os` has open directories that no later change of a path can redirect (`directory`), a flag that SIGINT and SIGTERM set (`signal`), and random numbers of the system (`random`).

### Changed

- The crate `splicefuzz-sys` is now `splicefuzz-os`. On crates.io a name that ends in `-sys` says that the crate binds a native library, and this one is the part of splicefuzz that talks to the operating system. It is still the only crate with `unsafe` code.

## [0.1.0] - 2026-12-25

The first release. splicefuzz runs a program once on an input and says how it ended. It does not fuzz yet, and it does not confine the program it runs.

### Added

- `splicefuzz repro`, a command that runs a target once and gives a typed verdict: completed with an exit code, crashed with a signal, or timed out. It reads the AddressSanitizer report that the target left and warns when the report and the verdict do not agree. The target gets a deadline, a process group, an environment with only what it was given, and an input it cannot change. It writes text or JSON (`--format json`), escapes every byte that comes from the target, and has documented exit codes.
- `splicefuzz doctor`, a command that says what the host offers: kernel, limits, core dumps, namespaces, Landlock, clang and its sanitizers. The layers of confinement are reported and not used yet.
- `splicefuzz-triage`, a `no_std` parser of AddressSanitizer reports that treats them as hostile text, with limits on everything it keeps. It is fuzzed.
- `splicefuzz`, the library behind the commands, and the crates under it: `splicefuzz-core` and `splicefuzz-engine`, which are `no_std`; `splicefuzz-exec`, which runs the target; and `splicefuzz-sys`, the only one with `unsafe` code, all of it listed in `docs/unsafe.md`.
- A static binary for Linux on x86-64. The archive has a CycloneDX bill of materials and signed provenance, and the build is reproducible.

[Unreleased]: https://github.com/santyxswc/splicefuzz/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.2.0
[0.1.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.1.0
