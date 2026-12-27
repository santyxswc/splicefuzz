# Changelog

All notable changes to splicefuzz are recorded in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

splicefuzz is guided by coverage now. `splicefuzz fuzz` keeps the inputs that reach new edges of a target that was compiled with `splicefuzz cc`, and finds bugs that a blind campaign does not. **A target that was not compiled with it needs the option `--blind`**, which does what 0.2.0 did.

### Added

- `splicefuzz fuzz` reads the coverage of the target and keeps the inputs that reach something new. The summary says how many edges the target has. `--max-edges` is the most that it may have.
- `splicefuzz fuzz --blind`, which does not look at the coverage. It is the way to fuzz a program that was not compiled with `splicefuzz cc`.
- `splicefuzz showmap`, a command that runs a target once and lists the edges that the input reached, each with its count, its module and offset and, if `llvm-symbolizer` is there, its function, file and line. The output is the same in every run, wherever the program is loaded. It writes text or JSON.
- The first roadblock, `targets/roadblocks/magic-bytes.c`: ten campaigns of ten get through it with coverage, and none without. `docs/roadblocks.md` has the measurements.
- CI compiles and fuzzes a target with clang 14, which is the oldest supported version.
- `splicefuzz-exec` has a setting for the coverage in `ForkExec`, and `LlvmSymbolizer`, which gives names to addresses in another process with an empty environment. `splicefuzz-engine` has `showmap` and the port `Symbolizer`, `splicefuzz-triage` the parser `parse_symbols`, which is fuzzed, and `splicefuzz` the function `showmap`.
- `splicefuzz cc` and `splicefuzz c++`, which run clang with the instrumentation that reports the coverage of a target, and link a small runtime into every program. `--asan` and `--ubsan` add the sanitizers. Under the names `splicefuzz-cc` and `splicefuzz-c++` the program can be the compiler of a build system.
- The runtime, in C. It counts the hits of each edge in memory of the fuzzer, so a crash loses nothing, and says how many edges a program has before its `main` runs. Without a fuzzer the program behaves as before.
- `docs/protocol.md`, which specifies the memory that the two sides share.
- `splicefuzz-proto`, a new `no_std` crate with the layouts of that memory, the decoders of what the target writes in it, which treat it as hostile and are fuzzed, and the source of the runtime.
- `splicefuzz-os` has memory that is shared with a target and never seen through a reference (`shared`), and a way to run a program that the user trusts (`tool`).
- `splicefuzz`, the library, has the function `cc`.
- `splicefuzz doctor` says whether clang accepts the options of the coverage.
- `splicefuzz-core` has the module `coverage`: traces of counts, the two tables of buckets, `classic` and `v5`, and the map of what was seen. Comparing counts that were not put in buckets does not compile. It is fuzzed.
- `splicefuzz-engine` keeps the inputs that reach something new, if the executor reports coverage. It mutates them like the seeds, runs each one 5 times when it enters to find what changes between runs, and saves a finding only if it reached something new. The new port `Feedback` judges the traces, and `CoverageFeedback` is the one that ships. There are events for each entry that is added and for each calibration, and the progress and the summary have the entries, the positions seen and the stability.
- `splicefuzz-store` writes the entries that a campaign adds to `queue/`, with their lineage, as safely as a finding.
- `splicefuzz fuzz --buckets classic|v5` chooses the table. It is stored in `splicefuzz/parameters` with the number of calibration runs.
- The log and the summary of `fuzz` have fields for the coverage, which are left out if there is none. `splicefuzz/parameters` has the lines `coverage` and `max-edges`.

### Changed

- **`splicefuzz fuzz` refuses a target that was not compiled with `splicefuzz cc`**, with the exit code 3, unless it has `--blind`.
- `Executor` has the function `map_len`, and `run` takes the trace that it fills. `Ports` has the field `feedback`, and `Corpus` the function `add`. An executor without coverage returns 0 and leaves the trace empty.
- The error for a lineage that names no parent says that the input is not a seed, because it can be about an entry of the queue too.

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
