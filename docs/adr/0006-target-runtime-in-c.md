---
status: accepted
date: 2026-12-25
---

# Write the runtime that is linked into the target in C

## Context and Problem Statement

Part of a fuzzer runs inside the program it tests. That part numbers the edges, counts them, answers the fuzzer, forks for each input, runs the persistent loop, calls `LLVMFuzzerTestOneInput` and records the operands of comparisons.

It is a guest in the process of someone else. It starts before `main`, it is called at every edge, and it shares the heap, the standard streams and the signal handlers with a program that knows nothing about it. If it allocates memory or prints, it changes the behavior it is there to observe.

The rest of the project is Rust. In which language is this part written?

## Decision Drivers

* It must not bring anything into the target that the target did not have.
* It must be built by the same clang that builds the target, with whatever flags that target needs.
* It must work in any C or C++ program, and later in Rust ones.
* Both sides of the control protocol must agree on every byte.

## Considered Options

1. C11, without heap or stdio, shipped as source and compiled together with the target
2. A static library written in Rust
3. The runtime of AFL++

## Decision Outcome

Chosen option: "C11, without heap or stdio, shipped as source and compiled together with the target".

* It does not call `malloc` or stdio, and it is never instrumented.
* Its symbols carry a prefix of the project and have hidden visibility, except for the names that clang or the harness require.
* It starts in a constructor, before `main`.
* It provides the `main` that calls `LLVMFuzzerInitialize` and `LLVMFuzzerTestOneInput`, so a libFuzzer harness needs no changes.
* Its source travels inside the `splicefuzz` binary, and `splicefuzz cc` compiles it with the clang that compiles the target.
* The header with the messages of the protocol is generated from the `splicefuzz-proto` crate, so there is one definition.

C has none of the guarantees that motivate the choice of Rust elsewhere. That is acceptable here because of where the code runs. The process of the target is already assumed to be compromised ([ADR 0009](0009-target-is-hostile.md)). An error in the runtime can spoil a result or crash the target, and it gives an attacker nothing that the target did not have. No security property of the fuzzer may depend on the runtime behaving well.

### Consequences

* Good, because the target gains a few small object files and no second language runtime.
* Good, because there is no binary to distribute for each version of clang.
* Good, because the same tools that developers use on C code apply to it.
* Bad, because the project has two languages, and the C part needs its own warnings, analysis and tests.
* Bad, because memory errors are possible in code that runs at every edge.
* Bad, because `splicefuzz cc` has to compile the runtime on the user's machine, where a different clang may reject it.

### Confirmation

The runtime will be compiled with `-Wall -Wextra -Wconversion -Werror`, checked with clang-tidy, the static analyzer of clang and CodeQL, and tested with ASan and UBSan. CI will cover the oldest and the newest supported clang. A CI job will regenerate the protocol header and fail if it differs from the committed one, and a test will compare the bytes that both sides produce.

## Pros and Cons of the Options

### C11, compiled with the target

* Good, because it adds the least to the process of the target.
* Bad, because of the second language and its lack of memory safety.

### A static library in Rust

* Good, because the whole project would be in one language, and the messages would have a single definition without generated code.
* Bad, because the library brings its own copy of the core library and its own panic handling into a foreign process.
* Bad, because it conflicts with a target that is also written in Rust.
* Bad, because most of its work is raw pointers, `fork` and exported symbols, which would be `unsafe` anyway.

### The runtime of AFL++

* Good, because it is well tested, and its file remains under Apache-2.0.
* Bad, because it implements the protocol of AFL++. The fuzzer would have to follow that protocol and its changes.
* Bad, because [ADR 0003](0003-aflpp-as-design-reference.md) decides not to copy code from AFL++.

## More Information

* [ADR 0004](0004-instrumentation-with-stock-clang.md), on the callbacks the runtime implements.
* `signal-safety(7)` in the Linux manual pages.

## Notes

**Note of 0.3.0 (2026-12-26).** The runtime numbers the edges, counts them and answers the greeting. It does not fork for each input, has no persistent loop, provides no `main` for `LLVMFuzzerTestOneInput` and records no comparisons yet.

* The source is in the crate `splicefuzz-proto`, next to the layouts that it shares with the fuzzer, so that it is in the package that is published. The generated header has the layouts of the shared memory, because there are no messages yet.
* `splicefuzz cc` compiles it each time that it links a program. Of the flags of the user, it only takes the ones that choose the machine or say where its files are.
* CI covers the oldest supported clang, which is 14, with one target. The strict warnings, the analyzer and all the tests are for clang 23.

**Note of 0.4.0 (2026-12-27).** The runtime creates a child for each input, has a persistent loop, and provides a `main` for `LLVMFuzzerTestOneInput`. It records no comparisons yet.

* It has three files: the counting, the forkserver with the persistent loop, and the `main`. The last one is linked only if it is asked for. It is the only one that uses the heap, because each input is a block of its own.
* The generated header has the messages too.
* A persistent child ends with `_exit`, so the destructors and `atexit` handlers of the target do not run in it. They do in the other two ways of running a target.
* The objects were linked before the ones of the program until 0.3.0. They are now the last, because the constructor of the forkserver has to run after those of the program.
