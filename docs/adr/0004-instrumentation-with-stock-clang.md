---
status: accepted
date: 2026-12-25
---

# Instrument targets with the SanitizerCoverage of stock clang

## Context and Problem Statement

A coverage-guided fuzzer needs the target to say which edges it executed. The compiler has to insert that code. AFL++ brings its own LLVM pass, which updates the map with inline instructions. Clang also ships a general mechanism, SanitizerCoverage, with several modes.

The modes differ in cost. These are measurements taken before the design was fixed, on a synthetic parser with many branches compiled at `-O2`, on the development machine under load. They will be repeated for `docs/performance.md`.

| Variant | Time per iteration | Against no instrumentation |
| --- | --- | --- |
| No instrumentation | 22 µs | 1 |
| Inline 8-bit counters | 31 µs | 1.4 |
| `trace-pc-guard`, with a call that increments the map | 57 µs | 2.6 |
| ASan only | 37 µs | 1.7 |
| ASan and `trace-pc-guard` | 70 µs | 3.2 |

The call measured does a plain increment. The one in the design does not let the counter wrap to zero, and its cost was not measured.

Which mechanism reports the coverage of a target?

## Decision Drivers

* Coverage must survive a crash, a call to `_exit`, a SIGKILL and a timeout, because those are the executions that matter most.
* The instrumentation must work with the clang a user already has.
* Each edge should be traceable to a file and a line.
* Comparisons must report their operands, for the comparison mutator.
* The cost must be known and published.

## Considered Options

1. `trace-pc-guard` with `pc-table` and `trace-cmp`
2. `inline-8bit-counters` with `pc-table` and `trace-cmp`
3. An own LLVM pass

## Decision Outcome

Chosen option: "`trace-pc-guard` with `pc-table` and `trace-cmp`".

* **`trace-pc-guard`** makes clang insert a call at each edge, with a pointer to a 32-bit guard. The runtime increments the byte of that edge in the shared map ([ADR 0005](0005-numbered-guards-and-exact-map.md)).
* **`pc-table`** adds a table with the address of each guard, from which `splicefuzz showmap` obtains file and line.
* **`trace-cmp`** makes clang call the runtime at each comparison with both operands. It is enabled with `splicefuzz cc --cmp`.

The call was chosen over the inline counter because it writes directly to shared memory. The coverage of an execution is in the hands of the fuzzer at every instant, however the execution ends. Inline counters live in the private memory of the target, and something has to copy them out before the process disappears.

The three were checked together with clang 23.1.7:

* The default mode already prunes redundant guards. The synthetic parser had 186 guards by default, 332 without pruning, 120 by basic block and 4 by function. With ASan there were 194, so the number belongs to the binary and not to the source code.
* In a comparison with a constant, the constant is the first argument, so the runtime knows which operand came from the program.
* At `-O2`, a `memcmp` of 8 bytes against a constant becomes an integer comparison that the hook sees. One of 24 bytes does not.
* The hooks for `memcmp` and `strcmp` only fire when the binary has ASan, which is what intercepts the C library. Without a sanitizer the plan is to compile with `-fno-builtin-memcmp` and its siblings and to interpose those functions. That is a hypothesis until comparisons are implemented, planned for v0.6.0.

### Consequences

* Good, because it needs no compiler plugin that has to be built for each LLVM version.
* Good, because no coverage is lost when the target dies.
* Good, because in forkserver mode the cost matters little: creating the process took about 150 µs in the same measurements.
* Bad, because in persistent mode the cost dominates. The program instrumented with calls took 1.85 times as long as the one with inline counters. For this reason the speed goal in persistent mode is only 50 % of AFL++, against 80 % with the forkserver.
* Bad, because the LLVM 23 documentation still marks `pc-table` as experimental. If it disappears, the file and line of each edge are lost and the fuzzer keeps working.
* Bad, because targets have to be compiled with clang.

Three ways to reduce the cost will be measured apart, in executions per second. All three are hypotheses:

1. inline counters, copied to the map at the end of each iteration;
2. inline counters whose section is mapped over the memfd at load time, which requires that section to be aligned to a page;
3. the call linked with link-time optimization, so that the compiler can inline it.

### Confirmation

The runtime will use only the documented callbacks of SanitizerCoverage, and CI will test it with the oldest and the newest supported clang. A target that crashes, one that calls `_exit` and one that is killed will have to leave their coverage in the map. `docs/performance.md` will publish the cost of each variant with the command that reproduces it.

## Pros and Cons of the Options

### `trace-pc-guard`

* Good, because of the shared memory, and because the runtime decides what a guard means.
* Bad, because of one function call per edge.

### `inline-8bit-counters`

* Good, because it is the cheapest of the measured variants.
* Bad, because the counters are private to the target, and a crash or a SIGKILL loses them unless they are remapped.
* Bad, because its counters wrap to zero, and it is also marked as experimental.

### An own LLVM pass

* Good, because it could update the shared map inline, which is what AFL++ does.
* Bad, because the internal interfaces of LLVM change between versions, and the pass would have to be built and tested against each one.
* Bad, because the effort would go into the compiler and not into the engine.

`-fsanitize=fuzzer-no-link`, the flag used to build for libFuzzer, is not an alternative: it enables inline counters and not guards, according to the source of the clang driver.

## More Information

* Clang documentation, SanitizerCoverage: <https://clang.llvm.org/docs/SanitizerCoverage.html>
* [ADR 0003](0003-aflpp-as-design-reference.md), on what is taken from AFL++.

## Notes

**Note of 0.3.0 (2026-12-26).** `splicefuzz cc` compiles with `trace-pc-guard` and `pc-table`. `trace-cmp` and the option `--cmp` are not there yet. Two details were left open:

* **`-fno-sanitize-link-runtime`.** Because of the coverage, clang links the runtime of UndefinedBehaviorSanitizer into a program that has no sanitizer. That runtime handles SIGSEGV, and a crash would look like an exit code. So this option is added when the command links a program and no sanitizer is on.
* **The oldest supported clang is 14.** The wrapper puts what it adds between `--start-no-unused-arguments` and `--end-no-unused-arguments`, so that `-Werror` does not fail because a command has no use for an option. Clang 14 is the first one that has them. CI runs all the tests with clang 23, and with clang 14 it compiles one target, lists its edges and fuzzes it.

The cost of each variant has not been measured again, and `docs/performance.md` does not exist yet.

**Note of 0.4.0 (2026-12-27).** `splicefuzz cc` takes `fuzzer` and `fuzzer-no-link` out of `-fsanitize=`. With them, clang would link libFuzzer and count in its own way, which is not this instrumentation. On a link, `fuzzer` asks for the `main` of the runtime instead.

[`docs/performance.md`](../performance.md) exists now. It compares whole fuzzers, with the goals of 80 % and 50 % that this record gives a reason for. The cost of each variant of the instrumentation, and the three ways to reduce it, are still not measured.
