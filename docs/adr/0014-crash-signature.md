---
status: accepted
date: 2026-12-28
---

# Tell crashes apart by the kind of error and three functions of the program

## Context and Problem Statement

A campaign saves many inputs for each bug, and a person wants to read one of each. There is no exact answer without fixing the bug: the known methods compare something that is easy to see, and are wrong in both ways. G. Klees and others showed for a hash of the stack that it splits some bugs and hides others ("Evaluating Fuzz Testing", 2018).

What is compared here is text that the target wrote, so it is hostile too ([ADR 0009](0009-target-is-hostile.md)).

What do two crashes have in common if they are the same bug?

## Decision Drivers

* The same input has to give the same signature in every run, so no address can take part.
* A static program, a dynamic one and one with the runtime of the sanitizer in a library have to give the same.
* A person has to be able to see why two crashes differ.
* It has to be possible to compare two rules on the same crashes, because this one has not been measured yet.
* The short form goes into file names and reports, whatever the target wrote.

## Considered Options

1. The coverage of the input, as AFL does
2. The place of the crash alone
3. All the frames of the stack
4. The kind of error and the first N functions of the program

## Decision Outcome

**The kind of error with the direction of the access, and the first 3 functions of the program in the stack of the error.** Coverage splits a bug for every different path to it, and a finding would need an instrumented target to be signed. The place alone joins all the bugs that show in a helper that copies bytes. All the frames split a bug for each way to call it. ClusterFuzz takes three frames too, and 3 to 5 is usual.

[`docs/triage.md`](../triage.md#signatures) has the ten rules. The ones that could have been others:

* **The function and not the line.** An error of one loop can show at two of its lines, and an edited file would give new signatures for old bugs. The price is that two bugs of the same kind in one function are one group. The policy can ask for the line.
* **The direction is a part of the kind.** It tells a read and a write in the same function apart, and costs nothing.
* **Frames are left out by their module and by their name.** Only the name works in a static program, and with the runtime that clang links into every program. Only the module works for a function of the C library that has no name. The names are a closed list: a program that defines a `memcpy` of its own loses that frame, and keeps the one that called it.
* **The rule does not look at the debug information.** Frames without a line are not left out, although most of them are not of the program, because then a build without `-g` would have other signatures.
* **The stacks of `free` and `malloc` do not take part.** They would tell two bugs apart that use the same dangling pointer in one place, which is rare, and split one that is freed on two paths, which is not.
* **The arguments of templates are left out.** The same bug in `Box<int>` and `Box<long>` is one line of code.
* **Lambdas keep their number.** Without it, all the lambdas of a function would be one.
* **For an exhausted stack, the set of functions that repeat.** Which one was the last depends on the size of the stack and on the input. A recursion of more functions than the limit of frames, or whose stack was cut, can still be split.
* **A timeout has no frames.** There is no report of where the program was.
* **Two signatures are equal if all their parts are**, and the hash is only their short form. It is FNV-1a with 64 bits, a few lines without a dependency. It does not resist somebody who looks for collisions, and does not have to: a target that wants two crashes in one group writes the same report twice.
* **The hash starts with the number of the rules**, `splicefuzz.signature/1`. When a rule changes, so does the number, and signatures of two versions are not mixed.

### Consequences

* Good, because the signature is a pure function of the report. It needs no target and can be computed again for old reports.
* Good, because the policy is a value, so a measurement can compare several.
* Bad, because without a symbolizer the frames are offsets. They are stable for one build only, the start of the program (`_start`) is one of them, and two calls of one function from different lines are two groups.
* Bad, because without a sanitizer there is only the signal.
* Bad, because the lists of names and modules are of Linux, glibc, musl and clang, and have to be kept up to date by hand.

### Confirmation

`testing/e2e/tests/suite/bugs.rs` runs eleven [planted bugs](../../targets/README.md#planted-bugs) by two ways each, in three builds and twice, and asks for one signature for each bug and no more. `crates/splicefuzz-triage/tests/suite/signature.rs` has the rules one by one, and `fuzz/fuzz_targets/crash_signature.rs` fuzzes them.

It was then measured on 1882 inputs of the planted bugs and on 8717 of seven libraries with nine CVEs, with [a protocol](../../bench/triage/protocol.toml) that was written before:

* No group had two known bugs. **The data could hardly have shown one:** the label of a CVE comes from the kind of error and the function on top too, and only one planted program has two bugs.
* Each bug was in one group, except for CVE-2017-5209, which was in two: a read after the heap and one after a global, in the same function.
* By function, 1 and 2 frames gave 21 groups on the libraries, 3 gave 23 and 5 gave 25. With 5, a second CVE was in two groups. By line, there were 29 to 44 groups, and one bug was in up to seven.
* With names, the signatures of the planted bugs were the same at `-O0`, `-O1` and `-O2`. The functions with the bugs are never inlined there.

So asking for the function and not for the line is supported by what was seen. The number 3, against 1 or 2, is neither supported nor refuted. [The tables](../triage.md#how-good-the-grouping-is) say what else this does not show. How often two bugs of a real program share a signature is still not known.
