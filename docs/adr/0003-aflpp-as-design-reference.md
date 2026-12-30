---
status: accepted
date: 2026-12-25
---

# Use AFL++ as a design reference and never as a source of code

## Context and Problem Statement

AFL++ is the reference for coverage-guided fuzzing. Most of what this project implements exists there in a form that has been tested for years, and ignoring it would mean repeating known mistakes. Its source is also the only precise description of several of its mechanisms, because parts of its documentation lag behind the code.

Its license changed. Since version 5.00c AFL++ is under AGPL-3.0. The files that are compiled into the target, among them the runtime `instrumentation/afl-compiler-rt.o.c`, remain under Apache-2.0. splicefuzz is published under Apache-2.0, and code taken from the AGPL part could not be distributed under that license alone.

How is AFL++ used, and what may come from it?

## Decision Drivers

* The code of this repository must be publishable under Apache-2.0 without doubts about its origin.
* Ideas that come from AFL++ must be credited.
* AFL++ is needed as a baseline, or there is nothing to compare with.
* A rule has to be simple enough to follow while writing code.

## Considered Options

1. Read and credit AFL++, copy nothing, and run it only as a separate program
2. Copy from the files that remain under Apache-2.0
3. Publish splicefuzz under AGPL-3.0 and reuse code freely
4. Not read the source of AFL++ at all

## Decision Outcome

Chosen option: "Read and credit AFL++, copy nothing, and run it only as a separate program".

* **It is read** to understand how a mechanism works and why. The version read is the tag `v5.03c`.
* **It is credited** where a design comes from it, in the decision records and in the design documents, together with the papers behind it.
* **It is not copied, translated or linked**, whatever the license of the file. The rule covers the Apache-2.0 files too, so that nobody has to remember which file is which.
* **It runs as a separate program** for baselines, at a pinned version. The planned baseline is 5.03c.

These are design points learned from AFL++ that splicefuzz adopts or answers:

| In AFL++ | Here |
| --- | --- |
| Guards numbered by default, with a map of the exact size of the program | The same idea. See [ADR 0005](0005-numbered-guards-and-exact-map.md) |
| A new bucket table since 5.00c | The classic table by default and the new one as an option, both measured |
| Since 5.00c, the persistent child signals the fuzzer directly, through a futex | The same division of work, over pipes |
| Deterministic stages enabled again by default | Optional, with their value measured by the ablation |
| Refuses to start when `core_pattern` is a pipe | The fuzzer sets the core limit of the target to 1, which the kernel treats as a special case |

The adapter for the protocol of AFL++ is not part of 1.0 ([ADR 0001](0001-scope-of-1-0.md)). If it is written later, its sources will be the runtime file under Apache-2.0 and observed behavior.

### Consequences

* Good, because the origin of the code is clear and the license of the project is not in question.
* Good, because the design starts from what is known to work, and says where it learned it.
* Good, because the license of a baseline that runs as a separate program does not reach this code.
* Bad, because this is not a clean-room process: the person who writes the code has read the original. The rule against copying depends on discipline and review, and no tool can prove it was followed.
* Bad, because a useful function under Apache-2.0 has to be written again even though its license would allow reuse.
* Bad, because AFL++ changes, and what these documents say about it is valid for the versions they name.

### Confirmation

The license check in CI will admit only dependencies with a license on an allow-list. The build of the baselines will live apart from the crates, with its versions pinned. Contributions are accepted under the rule in `CONTRIBUTING.md`. Before the forkserver is implemented, the statements about the protocol and the measurements will be checked again against the runtime of AFL++.

What these records say about the inside of AFL++ comes from reading its source. Only the speed of version 5.04a, from its official image, has been measured: about 4,800 executions per second with the forkserver and 133,000 in persistent mode, with a trivial target on one core of the development machine under load, before the design was fixed. It will be measured again.

## Pros and Cons of the Options

### Read, credit, do not copy

* Good, because it keeps what is most valuable in AFL++, its design knowledge.
* Bad, because it relies on discipline.

### Copy from the Apache-2.0 files

* Good, because the license allows it, and the runtime of AFL++ is well tested.
* Bad, because that runtime speaks the protocol of AFL++ and serves options this project does not have.
* Bad, because a repository that mixes both origins makes every later question about licenses harder.

### Publish under AGPL-3.0

* Good, because all the code of AFL++ would be available.
* Bad, because the runtime is linked into the user's program and the library is meant to be reused, and that license would discourage both.
* Bad, because it would turn the project into a variant of AFL++, which [ADR 0002](0002-own-engine-instead-of-libafl.md) rules out.

### Not read the source

* Good, because it gives the strongest argument about the origin of the code.
* Bad, because parts of the documentation contradict the current behavior, and a comparison with a tool that is not understood explains nothing.

## More Information

* AFL++: <https://github.com/AFLplusplus/AFLplusplus>
* A. Fioraldi, D. Maier, H. Eißfeldt, M. Heuse, "AFL++: Combining Incremental Steps of Fuzzing Research", USENIX WOOT, 2020.
* M. Zalewski, "Technical 'whitepaper' for afl-fuzz", the origin of the base design.

## Notes

**Note of 0.5.0 (2026-12-27).** The deterministic stages are `--walk`, off by default, and the [ablation](../ablation.md) has their value on seven targets. The two tables of buckets exist since 0.3.0, and have not been compared: that row is still a plan.

**Note of 0.6.0 (2026-12-27).** Comparisons are used [as in REDQUEEN, without its transformations and without colorization](../architecture.md#input-to-state), and give a dictionary. Both are off by default, for what [the ablation](../ablation.md#comparisons) says. The stage was written from the paper, and nothing was taken from CMPLOG of AFL++. The bounds are of this project. There is no value profile and comparisons are not split.

**Note of 0.8.0 (2026-12-28).** Which limit on memory a target gets is decided as AFL++ does: by the names that the runtimes of the sanitizers leave in the file of the program. The idea is taken and no code. The search reads the file in pieces and does not map it, and there is an option, `--memory-limit none`, for the programs that it gets wrong.

**Note of 0.9.0 (2026-12-30).** [The evaluation](../evaluation.md) runs AFL++ 5.05c, which came out on 2026-12-27, and not the 5.03c that was planned. The [tables of speed](../performance.md) and the [pilot of the bug bench](../../bench/cves/README.md) were measured with 5.03c.
