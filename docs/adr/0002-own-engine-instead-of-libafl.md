---
status: accepted
date: 2026-12-25
---

# Write the engine instead of building on LibAFL

## Context and Problem Statement

LibAFL is a Rust library of parts for building fuzzers: observers, feedbacks, schedulers, stages and executors. It is maintained, it is licensed under MIT or Apache-2.0, and it is what someone who needs a fuzzer in Rust for production should use. At the time of writing its latest version is 0.16.1.

A fuzzer built on it would find bugs sooner than one written from the start. It would also inherit most of the decisions this project wants to examine: how the map is read, when a trace is new, what a timeout means, how the target is started and killed.

Is the engine of splicefuzz an assembly of LibAFL parts, or its own code?

## Decision Drivers

* Each classic decision (forkserver, map size, buckets, energy, comparisons) should be derived again and measured, not inherited.
* Every mechanism needs a switch, so that the ablation table can say what it contributes.
* The same seed must give the same corpus in deterministic mode. No part of the engine may look at a clock or ask the system for randomness.
* The target is treated as hostile ([ADR 0009](0009-target-is-hostile.md)), and that affects the executor, the map and the parsers.
* The result has to be honest about its cost: an own engine will be slower and less complete.

## Considered Options

1. An own engine, with other fuzzers used only for comparison
2. A fuzzer assembled from LibAFL parts
3. Changes to an existing fuzzer, such as AFL++

## Decision Outcome

Chosen option: "An own engine, with other fuzzers used only for comparison".

The engine, the mutators, the scheduler, the runtime, the control protocol, the triage and the confinement are written in this repository. AFL++, libFuzzer and CASR (for crash clustering) are baselines: they run as separate programs, at pinned versions, and nothing here links to them.

The engine is a library with ports. `Executor`, `Feedback`, `Scheduler`, `Mutator`, `CorpusStore`, `EventSink` and `Clock` are traits defined by the engine and implemented elsewhere. It does not know what a process is, and the clock and the random streams are given to it.

Randomness follows the same rule. The generator is xoshiro256++ seeded with SplitMix64, written in the core crate, with one stream for each component. The `rand` crate documents that generated values may change in minor versions and that its `StdRng` and `SmallRng` are not portable, and a campaign that promises to repeat cannot depend on that.

Third-party crates are still used for what is not fuzzing: system calls, argument parsing and serialization.

### Consequences

* Good, because every mechanism can be switched off, and the difference is attributable to code that is in this repository.
* Good, because the ports make the engine testable with a synthetic target, without processes.
* Good, because properties that cross the whole design, such as determinism and the lineage of each input, can be built in from the first version.
* Bad, because it repeats work that others have done well, and it will contain errors that LibAFL fixed long ago.
* Bad, because it is expected to be slower than AFL++ and to miss features that LibAFL users take for granted.
* Bad, because there is no community of users to find its errors. The tests and the evaluation have to compensate for that.

### Confirmation

A project check will read the dependency graph and fail if a pure crate gains a dependency that has not been decided on. The random generator will be compared with the reference vectors of its algorithm and with `rand_xoshiro`, which is a test dependency only. A CI job will run the same campaign twice with the same seed and compare the hash of both corpora. The evaluation will publish the differences with AFL++ and libFuzzer, including the ones that are unfavorable.

## Pros and Cons of the Options

### An own engine

* Good, because the project can explain and measure each part.
* Bad, because of the effort, and of the maturity it will not have.

### LibAFL parts

* Good, because the parts are maintained and used by others.
* Good, because the license is compatible with this project.
* Bad, because an ablation would measure the parts of another project, assembled in one particular way.
* Bad, because determinism, lineage and the treatment of the map as untrusted memory would depend on the interfaces of the library.

This is the better choice for anyone whose goal is to fuzz a target rather than to study a fuzzer.

### Changes to AFL++

* Good, because it starts from the strongest baseline, and a small change can be compared with the original.
* Bad, because it is a large C program, and the rules of [ADR 0007](0007-unsafe-in-one-crate-and-pure-crates.md) could not be applied to it.
* Bad, because the result would be under AGPL-3.0. See [ADR 0003](0003-aflpp-as-design-reference.md).

## More Information

* LibAFL: <https://github.com/AFLplusplus/LibAFL>
* A. Fioraldi, D. Maier, D. Zhang, D. Balzarotti, "LibAFL: A Framework to Build Modular and Reusable Fuzzers", ACM CCS, 2022.
* CASR: <https://github.com/ispras/casr>
