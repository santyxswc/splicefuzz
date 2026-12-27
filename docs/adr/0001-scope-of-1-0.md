---
status: accepted
date: 2026-12-25
---

# Limit 1.0 to C and C++ targets with source code, on Linux x86-64

## Context and Problem Statement

A fuzzer has no natural end. There is always another kind of target, another sanitizer, another mutator, another power schedule and another operating system. AFL++ covers many of them after years of work by several people. A new fuzzer that covers each one a little gives its user no way to tell a limit of the tool from the absence of bugs.

This project wants to answer a narrower question: how much each classic mechanism of a coverage-guided fuzzer contributes, what stops it, and how far it is from AFL++. Every feature that is added has to be measured, tested against hostile targets and explained, so each one has a lasting cost.

What does 1.0 fuzz, and what does it leave out?

## Decision Drivers

* Every mechanism in 1.0 must be possible to switch on and off, and its effect must be measured.
* The evaluation, the triage and the confinement of the target matter more than the number of features.
* The limits must be stated before a user meets them.
* The scope should follow what was measured, not what other fuzzers offer.

## Considered Options

1. C and C++ targets with source code on Linux x86-64, with named non-goals
2. The same, plus the pieces that make daily operation more comfortable: a full terminal interface, compatibility with binaries built for AFL++, and synchronization between instances
3. Several hosts and kinds of target from the first stable version

## Decision Outcome

Chosen option: "C and C++ targets with source code on Linux x86-64, with named non-goals".

1.0 will have:

* **Host:** Linux on x86-64.
* **Targets:** C and C++ programs with source code, compiled with clang through `splicefuzz cc`. A harness is either a function `LLVMFuzzerTestOneInput`, the interface of libFuzzer and OSS-Fuzz, or a program that reads a file or its standard input.
* **Bug detection:** signals, AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan).
* **Executors:** `fork` and `exec` for each input, a forkserver, and a persistent mode with the input in shared memory.
* **Progress signal:** edges with their counts grouped in buckets, and comparisons: an operand found in the input is replaced by the other one, without transformations, and constants feed an automatic dictionary.
* **Scheduling and mutation:** a set of favored entries, two power schedules (explore and fast), havoc, splice, dictionaries in the AFL format, trimming, and optional deterministic stages.
* **Triage:** crash groups by signature, a severity class and a CWE for each group, minimization that preserves the signature, and reports in Markdown, JSON and SARIF.
* **Operation:** resuming a campaign, quotas for disk and memory, confinement of the target, a deterministic mode, and a mode for CI with a fixed budget.
* **Output:** a directory with the AFL layout, so that existing tools can read it, and statistics in JSON Lines.

The persistent mode is not optional. In the measurements taken before the design was fixed, on the development machine under load, starting a trivial target compiled with ASan took 6.1 ms and forking one that had already started took 0.99 ms. With ASan, a forkserver stays near a thousand executions per second on one core.

These are not goals of 1.0:

| Not in 1.0 | Reason |
| --- | --- |
| A full terminal interface | JSON Lines is the reference monitor. Only a minimal status display is planned |
| An adapter for the forkserver protocol of AFL++ | It would run binaries built with `afl-cc`. It is a fourth executor to test and a protocol that others change |
| Synchronization between instances | Independent instances can run side by side, but they do not exchange inputs |
| Bounded proofs with Kani | Property tests, fuzzing and mutation testing cover the same functions with less certainty |
| Value profile as a progress signal | It is one more signal to measure. Comparisons cover the first cases |
| Parsers for MemorySanitizer (MSan) and LeakSanitizer (LSan) reports | MSan needs every library to be instrumented. Leak detection doubled the cost of starting a process with ASan in the measurements, and is off during a campaign |
| arm64 | Nothing has been measured there |
| Windows and macOS as hosts | See [ADR 0010](0010-one-platform-now-seams-for-the-others.md) |
| Binaries without source code | They need another source of coverage, such as emulation |
| Targets in Rust, Go and other languages | In Rust, sanitizers need the nightly compiler, and the compiler excludes the coverage options from its stability guarantees |
| An own LLVM pass | The cost of not having it was measured and is accepted. See [ADR 0004](0004-instrumentation-with-stock-clang.md) |
| Comparisons after a transformation, and the power schedules MOpt and Entropic | The limit will be visible in the table of roadblocks, where AFL++ is expected to do better |
| Mutators that know a grammar or a structure | A format with a checksum will need a change in the harness |
| Stateful network protocols, kernels, snapshots, and fuzzing across machines | Each is a different kind of tool |

The tool is a fuzzing engine with declared limits. It is not a replacement for AFL++. The confinement of the target is defense in depth and not a proven boundary, and the severity class of a crash is a heuristic, not a proof that it can be exploited. The [threat model](../threat-model.md) describes the first point in detail.

### Consequences

* Good, because every mechanism in scope can be measured on its own and compared.
* Good, because one platform and one compiler make the confinement testable layer by layer.
* Good, because harnesses written for libFuzzer and OSS-Fuzz are meant to work without changes.
* Bad, because one instance uses one core, and without synchronization more cores do not add up to one campaign.
* Bad, because reads of uninitialized memory are invisible without MSan, and leaks are not reported.
* Bad, because a user with a binary already built for AFL++ has to compile it again.
* Bad, because some targets that AFL++ solves by trying transformations will not be solved here.

### Confirmation

A table of roadblocks will hold one small target for each obstacle, and will publish which ones the fuzzer passes and which ones stop it, next to AFL++ and libFuzzer. Each mechanism will have a switch in the command line, and the ablation table will use the same switches. The README will list the limits.

## Pros and Cons of the Options

### C and C++ with source code on Linux x86-64

* Good, because it is where the sanitizers and the existing benchmarks are, so results can be compared.
* Bad, because of the users it leaves out.

### The same, plus operational comfort

* Good, because a campaign on many cores would be practical, and existing AFL++ builds would work.
* Bad, because none of those pieces helps to answer the question of the project, and each one adds hostile input to handle: another protocol, or the directory of another instance.
* Bad, because they can be added later without changing the engine, so leaving them out now closes nothing.

### Several hosts and kinds of target

* Good, because more people could use it.
* Bad, because Windows has no `fork` and macOS has no memfd, namespaces or Landlock. Executors and confinement would be written several times before the first version is reliable.
* Bad, because the evaluation would have to be repeated on each platform to claim anything about it.

## More Information

* [Threat model](../threat-model.md), "What is not promised".
* C. Aschermann et al., "REDQUEEN: Fuzzing with Input-to-State Correspondence", NDSS, 2019. The comparison mutator of 1.0 uses its basic idea without the transformations.

## Notes

**Note of 0.5.0 (2026-12-27).** The [roadblocks](../roadblocks.md) are three, without the columns of AFL++ and libFuzzer, which come with the evaluation. Each mechanism of the queue and of the mutations has a switch, and the [ablation](../ablation.md) uses them, on the roadblocks and on four libraries.
