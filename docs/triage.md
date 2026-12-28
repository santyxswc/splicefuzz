# From a crash to a bug

A campaign saves inputs that end the target. Many of them are the same bug. This page says how splicefuzz decides what happened in a crash, which crashes are probably the same bug and which ones to read first, and in which forms that is written.

Three commands use it:

- [`triage`](cli.md#splicefuzz-triage) runs every crash and every hang of a campaign again, and does all that this page describes.
- [`tmin`](cli.md#splicefuzz-tmin) makes one input smaller while its signature is the same.
- [`repro`](cli.md#splicefuzz-repro) runs one input, and only does the first step.

The rules execute nothing. They are in [`splicefuzz-triage`](../crates/splicefuzz-triage), except the JSON and the SARIF, which are in [`splicefuzz-monitor`](../crates/splicefuzz-monitor).

**Planned, and not there yet:** a measurement of the signatures on real libraries with known bugs; and an optional class from [CASR](https://github.com/ispras/casr) next to the one of splicefuzz.

## What happened

Two things say it: how the process ended, which the operating system tells, and what it wrote to its standard error, which the target tells. `diagnose` joins them in one answer:

| Answer | When |
| --- | --- |
| AddressSanitizer | SIGABRT, and the last report of the text is one of AddressSanitizer |
| UndefinedBehaviorSanitizer | SIGABRT, and the last report is one of UndefinedBehaviorSanitizer |
| A signal | Any other signal, or no report, or a last report that cannot be read |
| A timeout | The deadline, whatever was written |

A target that completed has no cause, also if there is a report. `repro` then says that they contradict each other.

It is a chain: each link looks for the last report of one sanitizer. Of what they find, the one that starts last in the text is taken. A new sanitizer is a new link.

**Why SIGABRT.** splicefuzz runs every target with `abort_on_error=1`, so a sanitizer that stops a program does it with that signal. A report before a SIGSEGV did not cause it.

### Reports of UndefinedBehaviorSanitizer

They have two forms, and both are read:

- A check that failed: `file.c:3:5: runtime error: signed integer overflow: ...`, a stack and a summary. The kind comes from the words of the sentence. The place is in the program even without debug information.
- A signal that the runtime caught. It has the form of AddressSanitizer.

A sentence that is not known counts only if the summary of the sanitizer follows it, because Go and other languages write `runtime error` too. Then the kind is `undefined-behavior`.

Three things are not read: the messages of `-fsanitize-minimal-runtime`, which have no place; a program that was built with `-fsanitize-trap`, which ends with SIGILL and writes nothing; and what MemorySanitizer and LeakSanitizer write.

## Signatures

Two crashes with the same signature are in one group. The rules are in [ADR 0014](adr/0014-crash-signature.md):

1. The first part is **the kind of error, with `read` or `write`** if the report says it: `heap-buffer-overflow write`. A signal without a report is `signal 11`, and a timeout is `timeout`.
2. Then come **the first three frames of the program** in the stack of the error. The number is a part of the policy.
3. **Frames of others are left out:** the ones in the module of the C library, of the loader or of a sanitizer, and the ones whose function has a name of theirs or of the runtime of splicefuzz. The second rule is for static programs, and for the runtime that clang links into the program.
4. **What called the harness** (`LLVMFuzzerTestOneInput`) is left out, because each executor has its own driver.
5. **A frame is the name of its function.** Without a name it is the file name of its module and the offset. It is never an address. If neither is known, it is `?`, and only as the first one: the program jumped to somewhere without code.
6. **Names lose what changes between copies:** the arguments of templates (`Box<int>::get` is `Box<>::get`), parameters, the result, and suffixes of the compiler such as `.cold`, `.part.0`, `.isra.0` and `.constprop.0`. A lambda keeps its number, `main::$_0`, so a new lambda before it changes the signature.
7. **An inlined function is a frame**, because the symbolizer writes one for it. So optimization changes a signature less if there is debug information. Without it, an inlined function is not seen. A call that became a jump is never seen.
8. **Equal frames in a row are one.** When the stack is exhausted, only the functions that repeat take part, in alphabetical order: where the stack ended is chance.
9. **Where a block was freed or allocated does not take part.** One dangling pointer can be freed on several paths.
10. **The short form is 16 hexadecimal digits**, a hash of all the parts. It is safe in a file name. The parts are kept, escaped, so that a person can see why two crashes differ.

The policy is a value: the number of frames, and whether a frame is told by its function or also by its line. Two policies can be applied to the same crashes and compared. The default is `3-functions`.

## Classes

A class says what to read first, from the worst to the least:

| Class | What it is |
| --- | --- |
| `memory-corruption` | A bad write, a freed block that is used, a jump to a bad address |
| `invalid-read` | A read of memory that is not of the object |
| `unknown` | The report does not say enough |
| `undefined-behavior` | The language gives it no meaning, and what happens depends on the compiler |
| `stop` | The program ends, and nothing else is likely |
| `hang` | It reached the deadline |

**A class is a heuristic.** It comes from the kind of error alone. It does not say that a bug can be exploited, nor that it cannot. Every report that shows a class says so. The class of a group is the worst one of its findings.

| Kind of error | Class | CWE |
| --- | --- | --- |
| Heap overflow, write | `memory-corruption` | 122, 787 |
| Stack overflow of a buffer, write | `memory-corruption` | 121, 787 |
| Write before a local variable | `memory-corruption` | 124, 787 |
| Write out of a global, a container or a field | `memory-corruption` | 787 |
| Any of these, read | `invalid-read` | 125, and 127 before a local variable |
| Use of a freed block | `memory-corruption` | 416 |
| Use of a local variable after its function, or its scope | `memory-corruption` | 562, 825 |
| Double free, free of what is not from the heap | `memory-corruption` | 415, 590 |
| Negative size in a copy | `memory-corruption` | 195 |
| Index outside an array (UBSan) | `memory-corruption` | 129 |
| Object of another type (`vptr`), cast of Objective-C | `memory-corruption` | 843 |
| Access outside a local object (`local-bounds`), control flow integrity | `memory-corruption` | |
| Object that is too small (UBSan) | by the direction | 787, 125 |
| Use of poisoned memory | by the direction | |
| SIGSEGV in the first page, use of a null pointer (UBSan) | `stop` | 476 |
| SIGSEGV with an address that is not canonical, or that is the program counter | `memory-corruption` | |
| SIGSEGV elsewhere, `unknown-crash` | by the direction | |
| Signed or unsigned overflow | `undefined-behavior` | 190 |
| Shift | `undefined-behavior` | 1335 |
| Conversion that loses the value | `undefined-behavior` | 681 |
| Pointer that goes around the address space | `undefined-behavior` | 823 |
| Overlap in `memcpy`, `strcpy` and others | `undefined-behavior` | 475 |
| `malloc` with `delete`, and the like | `undefined-behavior` | 762 |
| Other checks of UBSan, `new` and `delete` of other sizes, ODR, order of initialization, pointers to different objects | `undefined-behavior` | |
| Division by zero, SIGFPE | `stop` | 369 |
| Exhausted stack | `stop` | 674 if a function repeats |
| Allocation that is too large, `calloc` that overflows, no memory | `stop` | 789, 190, 770 |
| SIGABRT, SIGILL, SIGTRAP | `stop` | |
| SIGBUS, SIGSEGV without a report, any other signal or kind | `unknown` | |
| Timeout | `hang` | |

"By the direction" is `memory-corruption` for a write, `invalid-read` for a read and `unknown` if it is not known. Where there is no CWE, none of them is right for all the errors of that kind, and no CWE is better than a wrong one. A SIGSEGV far from zero is one of these: the report does not say where the pointer came from.

What is done with the rest of a report:

- **The address and the remarks of the runtime** tell a null pointer from a wild one. A field of a large object behind a null pointer can be beyond the first page, and then looks like a wild pointer. For an address that is not canonical the processor does not tell the direction, and the runtime calls it a read. That word is not believed.
- **The size of the access** is shown and does not change the class. One byte out of bounds can be enough.
- **The stack** only tells a recursion from a large local variable.

## The three forms

`TriageReport` has the findings of a target in groups, the worst class first, then the largest group. Its limits are decided before the first finding: 10,000 inputs, 1000 groups and 512 bytes for each name by default. Nothing is left out in silence. A finding without room for its group is listed apart. An input that did not make the target fail is listed with what happened, and one that was not run with the reason. The inputs over the limit are counted.

- **Markdown**, for people. All text of the target is in code spans, where it has no meaning.
- **JSON**, `splicefuzz.triage/1`. It has everything.
- **SARIF 2.1.0**, for GitHub and other services that show code findings. A test checks what `triage` writes about the planted bugs against [the schema of OASIS](../testing/schemas/THIRD-PARTY.md).

### JSON

| Field | What it is |
| --- | --- |
| `schema`, `target` | `splicefuzz.triage/1`, and the name of the target |
| `policy` | How the signatures were made: `name`, `frames`, and `precision`, which is `function` or `line` |
| `class_note` | The sentence that says that a class is a heuristic |
| `findings` | How many inputs made the target fail |
| `classes` | For each class, the worst first, how many `groups` have it |
| `groups` | For each group: `id`, `signature`, `kind`, `frames`, `class`, `worst`, `count` and the names of its `inputs` |
| `ungrouped` | The findings without a group |
| `not_reproduced` | The inputs with which the target did not fail as before: `input`, `verdict`, and `contradictory`, which is `true` if it completed and left a report of a sanitizer |
| `not_run` | The inputs that were not run: `input` and `reason` |
| `omitted` | How many more there were over the limit |

`id` is the name of the group, also in the Markdown and in the [report directory](cli.md#the-report-directory). It is the signature, with `-2` if another group has the same digits.

`worst` and each element of `ungrouped` are a finding: `input`, `reported_by` (`asan`, `ubsan`, `signal` or `timeout`), `kind`, `class`, `cwes`, `function`, `file`, `line` and `column`. What is not known is `null`.

### SARIF

- **A group is a result.** `occurrenceCount` says how many findings it has.
- **The rule is who reported it, the kind and the first CWE:** `asan-heap-buffer-overflow-cwe-122`. A kind that this version does not know is `unknown-error`, never a word of the target.
- **The CWE is a tag**, `external/cwe/cwe-122`, which is what GitHub reads. Section 3.8.2.1 of the format recommends taxonomies instead.
- **`partialFingerprints` has the signature**, as `splicefuzzSignature/v1`, so a service knows a bug again in the next upload.
- **What has no group is only counted**, in the properties of the run: `ungroupedFindings`, `notReproduced`, `notRun` and `omitted`.
- **There is no `security-severity`.** GitHub would show the heuristic as "critical" or "high".
- **There is no column.** Clang counts bytes, and the format only knows units of UTF-16 and code points.
- **The level** is `error` for `memory-corruption` and `invalid-read`, `note` for `hang`, and `warning` for the others.

**The path comes from the target.** A result has a file only if its path is inside the source root that the caller gives, after `.` and `..` are resolved in the text. It is written relative to it, with `%SRCROOT%` as its base. `/etc/passwd`, `../../etc/passwd` and everything else outside keep the function and lose the file. A path that is relative already is taken as relative to the source root, so a `file://` becomes the name of an odd directory. Nothing is opened to check it, and a link inside the source root is not followed.

GitHub only shows a result that has a file. The others are in the Markdown and in the JSON.

## What this does not tell

- **How many bugs there are.** A group is a guess. Two bugs of the same kind in the same functions are one group, and one bug that is reached through other functions is several. The [planted bugs](../targets/README.md#planted-bugs) show that the rules work on small programs, where both ways to reach a bug pass through the same functions. They do not show how often the rules fail on a real library. That was not measured yet.
- **Whether a bug can be exploited**, or how bad it is for whoever uses the program.
- **Where the mistake is.** The first frame is where it was noticed. A corrupted heap is often noticed far from the write that broke it.
- **Anything about a timeout.** All of them are one group, because there is no stack to compare.
- **Much about a crash without a sanitizer.** Only the signal is known, so all the crashes with SIGSEGV are one group. Build the target with `--asan` or `--ubsan` for the triage.
- **The truth, if the target lies.** It writes the report, so it chooses the kind, the frames and with them the group and the class. [What a target can do to its own triage](threat-model.md#what-the-triage-opens) is in the threat model.
- **Whether a crash that did not happen again is not a bug.** Each input is run once. A crash that depends on chance, on time or on the inputs before it can stay away.
- **Whether a smaller input still has the same bug.** `tmin` knows that the signature is the same, and a signature is a guess.
- **Whether two builds have the same bug, without names.** A frame without a name is an offset, which changes when the program is built again. The names of `llvm-symbolizer` do not. The same crash with names and without them has two signatures.
