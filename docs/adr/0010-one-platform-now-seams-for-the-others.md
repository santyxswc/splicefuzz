---
status: accepted
date: 2026-12-25
---

# Support Linux only in 1.0 and keep the seams open for other platforms

## Context and Problem Statement

1.0 runs on Linux x86-64 ([ADR 0001](0001-scope-of-1-0.md)). macOS and Windows are reasonable directions for later. A fuzzer touches the operating system in more places than most programs: it creates processes, shares memory, limits resources and confines what it runs. Code written without thinking about other systems spreads those assumptions everywhere. Code written for them in advance is abstraction that nobody uses and nobody tests.

How much of the design should account for platforms that 1.0 does not support?

## Decision Drivers

* 1.0 must not carry features for platforms it does not support.
* A new host should not change the engine, the mutators or the triage.
* An abstraction needs real uses, or its shape is a guess.
* A seam that nothing checks closes without anyone noticing.
* The tool must not become less safe, without saying so, on a host where its defenses are missing.

## Considered Options

1. One platform, with a few seams that 1.0 uses and CI checks
2. One platform, with no provision for others
3. Linux and macOS in 1.0

## Decision Outcome

Chosen option: "One platform, with a few seams that 1.0 uses and CI checks".

| Seam | Decision | What checks it |
| --- | --- | --- |
| The engine knows no processes and no systems | The pure crates do not name `fork`, signals, descriptors or paths | `cargo xtask layers` and the `no_std` build |
| What depends on the system lives in one crate | `splicefuzz-sys` is the only crate with `cfg(target_os)` and with `unsafe` | `cargo xtask layers`, and `unsafe_code = "forbid"` in the others |
| The executor is a port | Three implementations in 1.0, and a synthetic target in the tests | One contract test suite for all of them |
| The carrier of the map is a detail of the executor | A sealed memfd is the only one in 1.0 | The contract test suite |
| Reports and statistics are neutral | Their schemas have fields for the system, the architecture and the kind of instrumentation from the first version | A schema test |
| A missing confinement is announced | The campaign runs only in the mode the user accepted, and the report records it | A test of the exit code and of the field in the report |

The carrier of the map has a single implementation, so that seam is the least certain of the list.

None of the following is in 1.0. It is written down so that the cost is not underestimated.

| Later work | What it needs |
| --- | --- |
| Linux on arm64 | Measurements, tests and release binaries. Nothing has been tried there yet |
| Targets written in Rust | Linking the runtime into a binary instrumented by the same LLVM pass. It depends on that pass being available in stable Rust |
| Binaries without source code | An adapter for the protocol of AFL++ could drive its emulation mode. This is a hypothesis |
| macOS as a host | It has `fork`, but no memfd, namespaces or Landlock. The map would travel in POSIX shared memory, and the confinement would be a different one |
| Windows as a host | It has no `fork`. It needs an executor that works inside one process or from snapshots, and another way to instrument |

Windows is the most expensive step, and is not expected before a second major version.

### Consequences

* Good, because a new host is a new part of `splicefuzz-sys` and new executors, without changes to the engine.
* Good, because the separation also helps 1.0: the engine is tested with a synthetic target, without processes.
* Good, because files written by early versions will already say where they come from.
* Bad, because the seams are designed without a second host to test them. Some of them will turn out to be in the wrong place.
* Bad, because type-checking for another system says that the code compiles there, not that it works.
* Bad, because users of macOS and Windows have to run the fuzzer in a Linux virtual machine until then.

### Confirmation

`cargo xtask layers` will fail on a forbidden dependency. A CI job will run `cargo check` on the pure crates for `aarch64-apple-darwin` and `x86_64-pc-windows-msvc` in every pull request, and build them for `x86_64-unknown-none`. Nothing will be published for those hosts before they are supported.

## Pros and Cons of the Options

### One platform with checked seams

* Good, because the cost is small, and most of it is already paid by [ADR 0007](0007-unsafe-in-one-crate-and-pure-crates.md).
* Bad, because some of it may never be used.

### One platform with no provision

* Good, because it is the least code for 1.0.
* Bad, because descriptors, signals and paths would reach the engine, where they are convenient, and removing them later would mean rewriting the part that determinism depends on.

### Linux and macOS in 1.0

* Good, because the seams would be tested by a real second system.
* Bad, because the confinement of the target would have to be designed twice, and the claims of the threat model would hold on one host and not on the other.
* Bad, because the evaluation would have to be repeated on a second system before anything could be claimed about it.

## More Information

* [ADR 0005](0005-numbered-guards-and-exact-map.md), on the carrier of the map.
* [Threat model](../threat-model.md), on what is lost when a layer is missing.
