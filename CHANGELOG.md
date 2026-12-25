# Changelog

All notable changes to splicefuzz are recorded in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
