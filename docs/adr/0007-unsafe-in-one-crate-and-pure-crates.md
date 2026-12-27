---
status: accepted
date: 2026-12-25
---

# Confine unsafe code to one crate and build the engine without the standard library

## Context and Problem Statement

A fuzzer needs things that safe Rust does not offer: memory shared with another process, code that runs between `fork` and `exec`, namespaces and raw system calls. If each part of the program does its own, `unsafe` spreads, and nobody can say which invariants hold it together.

A second problem looks unrelated and has the same answer. A campaign that promises to repeat cannot read the clock, iterate over a hash table with a random order, or ask the system for random numbers in the middle of a decision. One such call in the engine breaks the promise, and in review it looks like any other line.

How is it guaranteed that `unsafe` stays in one place, and that the engine depends only on what it is given?

## Decision Drivers

* The guarantee should come from the compiler and not from the attention of a reviewer.
* Every `unsafe` block must be visible in review, with the reason why it is correct.
* The code that parses text and messages from the target must not be able to reach the host.
* The rule must be checked automatically in every change.

## Considered Options

1. One crate with `unsafe`, pure crates that are `no_std`, and a dependency rule checked in CI
2. The standard library everywhere, with lints and review
3. Counting `unsafe` blocks with a tool and watching the number

## Decision Outcome

Chosen option: "One crate with `unsafe`, pure crates that are `no_std`, and a dependency rule checked in CI".

| Crate | Role | Standard library | `unsafe` |
| --- | --- | --- | --- |
| `splicefuzz-core` | Inputs, traces, novelty, energy, mutation operations as data, random streams | No | Forbidden |
| `splicefuzz-proto` | Messages of the control channel | No | Forbidden |
| `splicefuzz-triage` | Sanitizer reports, signatures, severity, report models | No | Forbidden |
| `splicefuzz-engine` | Ports and use cases: campaign, calibration, minimization | No | Forbidden |
| `splicefuzz-mutators` | Havoc, splice, dictionary, comparisons, deterministic stages | No | Forbidden |
| `splicefuzz-os` | memfd, the shared map, pipes, processes, limits, namespaces, Landlock | Yes | Allowed, with a ledger |
| `splicefuzz-exec` | Executors, the auxiliary process, the symbolizer process | Yes | Forbidden |
| `splicefuzz-store` | Corpus, crashes and checkpoints on disk | Yes | Forbidden |
| `splicefuzz-monitor` | JSON Lines and the statistics files of AFL | Yes | Forbidden |
| `splicefuzz` | Facade: one function per use case | Yes | Forbidden |
| `splicefuzz-cli` | Arguments, exit codes, escaped output | Yes | Forbidden |

**Note of 0.5.0 (2026-12-27).** The parser of dictionaries is in `splicefuzz-core` and not in `splicefuzz-mutators`: `splicefuzz-store` reads the file, and an adapter does not depend on the mutators. What a mutator does with the words is in `splicefuzz-mutators`, as the table says. Both crates are pure, so the rule is the same.

"Forbidden" is `unsafe_code = "forbid"`, which the compiler enforces. The first five crates are the pure ones: `no_std` with `alloc`. They have no function that opens a file, starts a process or reads the clock.

**The dependency rule.** Dependencies point towards `splicefuzz-core` and never back. The engine defines the traits it needs, the outer crates implement them, and only the facade puts them together. `splicefuzz-core` and `splicefuzz-proto` have no third-party dependency.

**The ledger.** In `splicefuzz-os` every `unsafe` block holds one operation and has a `SAFETY` comment. `docs/unsafe.md` will list each block with its file, its operation and its invariant. The file will be generated, so a new block will always appear in the diff of a pull request.

### Consequences

* Good, because looking for a memory error in the project's own Rust code means reading one crate.
* Good, because an engine that reads the clock or opens a file does not compile.
* Good, because the parser of sanitizer reports, which reads text written by the target, has no access to the host.
* Good, because the pure crates can be tested without processes and do not name an operating system.
* Bad, because `HashMap` is not available. `BTreeMap` takes its place, and it always iterates in the same order, which determinism needs anyway.
* Bad, because energy has to be computed with integers, without logarithms or floating-point powers.
* Bad, because dependencies of the pure crates must support `no_std`.
* Bad, because the rule covers the project's own code. Dependencies may contain `unsafe`, and the C runtime is outside it by nature ([ADR 0006](0006-target-runtime-in-c.md)).
* Bad, because eleven crates are many for a program of this size, and moving a type between them is work.

### Confirmation

`cargo xtask layers` will read the dependency graph and fail on a forbidden edge. A CI job will build the pure crates for `x86_64-unknown-none`, a target without a standard library. In `splicefuzz-os`, the lints `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block` and `unsafe_op_in_unsafe_fn` will be denied. The crates that parse will also deny `unwrap`, `expect`, `panic`, unchecked indexing and unchecked arithmetic. CI will regenerate the ledger and fail if it differs. Miri will run on the type that wraps the shared map. It cannot run the code that handles processes, which will be tested with ASan instead.

## Pros and Cons of the Options

### One crate with `unsafe`, pure crates without the standard library

* Good, because both properties are checked on every build.
* Bad, because of the restrictions on the pure crates.

### The standard library with lints and review

* Good, because development is easier and every library is available.
* Bad, because a list of forbidden functions is never complete, and a dependency can call them without the lint noticing.

### Counting blocks with a tool

* Good, because it needs no change to the structure of the code, and it can look into dependencies.
* Bad, because a number says nothing about whether the blocks are correct.
* Bad, because it allows `unsafe` anywhere as long as the total is acceptable.

## More Information

* `x86_64-unknown-none` in the rustc book: <https://doc.rust-lang.org/rustc/platform-support/x86_64-unknown-none.html>
* clippy lint list, `undocumented_unsafe_blocks`: <https://rust-lang.github.io/rust-clippy/master/index.html#undocumented_unsafe_blocks>

## Notes

**Note of 0.3.0 (2026-12-26).** `splicefuzz-proto` has the layouts of the shared memory, the decoders of what the target writes in it, and the C source of the runtime as text. It gets the messages of the control channel when that channel exists.

**Note of 0.4.0 (2026-12-27).** `splicefuzz-proto` has the messages of the channel, and the rules of their order as a type without input, output or clock. The new `unsafe` code is the memory for the input, in `splicefuzz-os`. The pipes need none.
