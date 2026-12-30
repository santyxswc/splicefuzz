# From a crash to a bug

A campaign saves inputs that end the target. Many of them are the same bug. This page says how splicefuzz decides what happened in a crash, which crashes are probably the same bug and which ones to read first, and in which forms that is written.

Three commands use it:

- [`triage`](cli.md#splicefuzz-triage) runs every crash and every hang of a campaign again, and does all that this page describes.
- [`tmin`](cli.md#splicefuzz-tmin) makes one input smaller while its signature is the same.
- [`repro`](cli.md#splicefuzz-repro) runs one input, and only does the first step.

The rules execute nothing. They are in [`splicefuzz-triage`](../crates/splicefuzz-triage), except the JSON and the SARIF, which are in [`splicefuzz-monitor`](../crates/splicefuzz-monitor).

[How good the grouping is](#how-good-the-grouping-is) was measured on planted bugs and on real libraries.

**Planned, and not there yet:** an optional class from [CASR](https://github.com/ispras/casr) next to the one of splicefuzz.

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
| `limits`, `sandbox` | What the target could use and where it ran, with the form that they have in [`repro`](cli.md#json) and in [the sandbox](cli.md#what-the-output-says). They are in what the command writes. The function `write` of the library, which knows only the findings, leaves them out |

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

## How good the grouping is

It was measured on bugs whose truth is known. What is claimed was written in [the protocol](../bench/triage/protocol.toml) before the campaigns, with their seeds, budgets and options:

1. No group has two bugs.
2. Each bug is in three groups at most, and the median is one.
3. `tmin --keep signature` never changes the group of an input, and the smaller input is still the same bug by the truth.

**The three are met on both sets, but the first one could hardly fail on them.** [Below](#what-this-does-and-does-not-show) is why.

- **Set A, the planted bugs:** eleven bugs in the ten programs of [`targets/bugs`](../targets/README.md#planted-bugs). The truth is the mark that the program writes, which does not depend on a stack. 20 campaigns of 10,000 executions for each program.
- **Set B, seven libraries** of the [bug bench](../bench/cves/README.md), with nine CVEs. The truth is weaker: the rule of `cve.toml`, which is the kind of error and the functions. 10 or 20 campaigns for each library, of 200,000 to 3,000,000 executions.

The inputs are all the files that these campaigns saved in `crashes/`. None of them saved a hang. Every input of set A showed one bug and no more.

### Four ways to count

| | Set A | Set B |
| --- | --- | --- |
| Campaigns | 200 | 130 |
| "Unique crashes": files in `crashes/`, all campaigns together | 1991 | 8743 |
| Different inputs among them | 1882 | 8717 |
| Clusters of CASR | 14 | 26 |
| **Groups of `triage`** | **11** | **23** |
| Bugs whose truth is known | 11 | 9, and an unknown number of others |

For each target, with the median and the range of what one campaign saved:

| Target | Crashes of one campaign | Different inputs | Clusters of CASR | Groups | Known bugs | Groups of something else |
| --- | --- | --- | --- | --- | --- | --- |
| `stack-write` | 3 (2–3) | 59 | 2 | 1 | 1 | 0 |
| `heap-write` | 6 (5–6) | 116 | 1 | 1 | 1 | 0 |
| `heap-read` | 3 (3–3) | 59 | 2 | 1 | 1 | 0 |
| `use-after-free` | 19.5 (15–23) | 350 | 1 | 1 | 1 | 0 |
| `double-free` | 11 (9–13) | 216 | 1 | 1 | 1 | 0 |
| `null-dereference` | 3 (3–3) | 56 | 1 | 1 | 1 | 0 |
| `division-by-zero` | 10 (8–12) | 199 | 2 | 1 | 1 | 0 |
| `signed-overflow` | 28 (22–34) | 559 | 1 | 1 | 1 | 0 |
| `recursion` | 13.5 (11–15) | 226 | 1 | 1 | 1 | 0 |
| `neighbours` | 3 (2–4) | 42 | 2 | 2 | 2 | 0 |
| c-ares | 7 (1–15) | 141 | 1 | 1 | 1 | 0 |
| cJSON | 87 (77–95) | 1712 | 2 | 1 | 1 | 0 |
| libplist | 15 (9–25) | 305 | 1 | 3 | 1 | 1 |
| libxml2 | 6.5 (0–41) | 118 | 1 | 1 | 1 | 0 |
| MD4C | 308.5 (149–483) | 6248 | 13 | 10 | 3 | 7 |
| Oniguruma | 7 (1–18) | 172 | 7 | 6 | 1 | 5 |
| OpenSSL | 1 (1–2) | 21 | 1 | 1 | 1 | 0 |

**Nobody knows how many bugs the 13 groups of something else are.** The one of libplist is an `assert` that fails: 51 inputs that end with SIGABRT and no report, so the group is only `signal 6`, and any other `assert` of the program would be in it too. CASR has no report of them, because it needs GDB for that, which was not there. Three of the five groups of Oniguruma are `bbuf_free` < `onig_node_free` with three different callers, which are most likely one bug.

### The claims

| | Groups with two bugs | Groups of a bug: median | Most | Bugs in more than one group |
| --- | --- | --- | --- | --- |
| Set A, `triage` | 0 | 1 | 1 | none |
| Set A, CASR | 0 | 1 | 2 | `stack-write`, `heap-read`, `division-by-zero`: 2 each |
| Set B, `triage` | 0 | 1 | 2 | CVE-2017-5209: 2 |
| Set B, CASR | 0 | 1 | 2 | CVE-2019-11835, CVE-2018-11545, CVE-2018-11546: 2 each |

**The bug in two groups** is CVE-2017-5209 of libplist. Both have the frames `base64decode_block` < `base64decode` < `xml_to_node`. One is a `heap-buffer-overflow read` (157 inputs) and the other a `global-buffer-overflow read` (97). The commit that fixes the CVE ends two ways of reading out of bounds there, so two groups may even be the better answer. CASR has them in one cluster.

**Where CASR has two clusters** and `triage` one group, it compares the line of each frame, and the whole stack. In the planted bugs, the two clusters are the two places that call the function with the bug. In cJSON they are two lines of `cJSON_Minify`. In CVE-2018-11545 and CVE-2018-11546, the function with the bug was reached through other functions.

### Next to CASR

[CASR](https://github.com/ispras/casr) 2.13.1 got the same inputs, with its defaults: `casr-san` or `casr-ubsan` for each input, and then `casr-cluster -c`. [The bench](../bench/triage/README.md) has the exact commands, and what the container made necessary.

| Pairs of inputs of one target | Set A | Set B |
| --- | --- | --- |
| Together in both | 288,873 | 8,789,311 |
| Together in `triage`, apart in CASR | 8586 | 19,178 |
| Apart in `triage`, together in CASR | 0 | 15,463 |
| Apart in both | 416 | 12,220,112 |

The adjusted Rand index is 1.00 for MD4C and 0.96 for Oniguruma, the two targets where both have several groups that are not the same, and 1.00 for `neighbours`. It is 1.00 where both have one group. Where one of them has a single group and the other does not, it is 0.00 by its definition, and says nothing: `stack-write`, `heap-read`, `division-by-zero`, cJSON and libplist. The 51 inputs without a report of CASR are in no pair.

**This does not say which one is better.** CASR does things that splicefuzz does not. It reads crashes without a sanitizer through GDB, and reports of many more languages. It clusters by how far apart two stacks are, and not by whether they are equal, so it can join two stacks that differ in one frame in the middle. The class and the severity do not mean the same either:

| Bug | Class of splicefuzz | Severity of CASR |
| --- | --- | --- |
| `stack-write`, `heap-write`, `neighbour-write`, CVE-2016-5180, CVE-2018-11545 | `memory-corruption` | EXPLOITABLE |
| `use-after-free`, `double-free` | `memory-corruption` | NOT_EXPLOITABLE |
| `heap-read`, `neighbour-read`, and the other seven CVEs | `invalid-read` | NOT_EXPLOITABLE |
| `signed-overflow` | `undefined-behavior` | NOT_EXPLOITABLE |
| `null-dereference`, `division-by-zero`, `recursion` | `stop` | NOT_EXPLOITABLE |

All the inputs of a bug got the same one. Both are heuristics, and neither is called right here.

### Smaller inputs

`tmin --keep signature` ran on 20 inputs of each bug, or on all of them if there were fewer. The results were run again by `triage` and labelled again.

| | Set A | Set B |
| --- | --- | --- |
| Inputs | 216 | 180 |
| Refused | 0 | 0 |
| Ended at the budget and not at a fixed point | 0 | 15 |
| **Results in another group** | **0** | **0** |
| **Results with another bug** | **0** | **0** |

| Bug | Bytes before: median and range | Bytes after | Executions |
| --- | --- | --- | --- |
| `stack-write` | 32 (9–63) | 9 (9–9) | 45.5 (39–48) |
| `heap-write` | 23 (4–63) | 7 (3–9) | 39.5 (22–48) |
| `heap-read` | 19.5 (2–63) | 2 (2–2) | 16.5 (13–21) |
| `use-after-free` | 23.5 (4–37) | 2 (2–2) | 23 (16–29) |
| `double-free` | 18.5 (4–63) | 2 (2–3) | 21.5 (17–30) |
| `null-dereference` | 4.5 (2–63) | 2 (2–2) | 10.5 (9–16) |
| `division-by-zero` | 4 (2–63) | 2 (1–2) | 15 (8–21) |
| `signed-overflow` | 43 (2–63) | 2 (2–11) | 31.5 (9–87) |
| `recursion` | 5 (1–63) | 1 (1–1) | 11 (4–27) |
| `neighbour-read` | 8 (3–63) | 3 (3–3) | 21.5 (10–24) |
| `neighbour-write` | 3 (3–63) | 3 (3–3) | 17 (16–27) |
| CVE-2016-5180, c-ares | 20.5 (2–1992) | 2 (2–2) | 20 (9–27) |
| CVE-2019-11835, cJSON | 28 (2–1058) | 1 (1–2) | 15.5 (7–30) |
| CVE-2017-5209, libplist | 6030.5 (779–391,148) | 4408 (66–4520) | 10,003 (2302–10,003) |
| CVE-2015-8317, libxml2 | 42.5 (27–64) | 19 (19–24) | 166 (159–291) |
| CVE-2018-11545, MD4C | 45.5 (19–316) | 14 (14–20) | 95.5 (86–164) |
| CVE-2018-11546, MD4C | 27.5 (13–153) | 12 (12–17) | 74.5 (67–147) |
| CVE-2018-11547, MD4C | 1253 (200–4455) | 99.5 (88–194) | 922 (823–1728) |
| CVE-2017-9226, Oniguruma | 53.5 (7–576) | 7 (7–7) | 58.5 (41–89) |
| CVE-2014-0160, OpenSSL | 64.5 (31–6001) | 50 (6–3916) | 247.5 (49–10,003) |

**libplist is where it does badly:** 14 of its 20 inputs used the whole budget of 10,000 and stayed large.

**What the signature is worth there.** While the inputs of `neighbours.c` got smaller, 16 smaller ones crashed with the other bug and were refused. "It still crashes" would have taken them. The command does not offer that rule. The test `an_oracle_that_only_wants_a_crash_slides_to_the_neighbour`, in [`tmin.rs`](../testing/e2e/tests/suite/tmin.rs), has it, and ends with the other bug each time.

### Other policies

The result is the default, which was measured first. This is a second look at the same inputs, and not a choice that was tested on others:

| Policy | Set A: groups | Most of a bug | Set B: groups | Most of a bug | CVEs in more than one group |
| --- | --- | --- | --- | --- | --- |
| **3 frames, by function** | 11 | 1 | 23 | 2 | 1 |
| 1 frame, by function | 11 | 1 | 21 | 2 | 1 |
| 2 frames, by function | 11 | 1 | 21 | 2 | 1 |
| 5 frames, by function | 11 | 1 | 25 | 2 | 2 |
| 1 frame, by line | 11 | 1 | 29 | 7 | 3 |
| 2 frames, by line | 14 | 2 | 31 | 7 | 3 |
| 3 frames, by line | 14 | 2 | 36 | 7 | 4 |
| 5 frames, by line | 14 | 2 | 44 | 7 | 5 |

None of them has two known bugs in one group. By line, one bug is in up to seven groups. 1 and 2 frames join the three groups of `bbuf_free`, and lose nothing that these bugs can show.

### Other builds

The same 1882 inputs of set A, on nine builds:

| Build | `-O2` | `-O1` | `-O0` |
| --- | --- | --- | --- |
| With lines | 11 groups | 11 | 11 |
| Without debug information, with names (`-g0`) | 11 | 11 | 11 |
| Without names (`-g0 -s`) | 14 | 14 | 20 |

With names, every input has the same signature in the six builds. The functions with the bugs are `noinline`, so this does not show what [inlining](#signatures) does. Without names a frame is an offset, so no signature is the one of another build with names, and a function that is called from two places can be two groups. No group has two bugs in any of the nine.

### What this does and does not show

- **The first claim is hardly tested.** In set A, only `neighbours.c` has two bugs that could be mixed, and it was written so that a read and a write tell them apart. In set B, the rule that gives an input its CVE looks at the kind of error and the function on top, and so does the signature. So two CVEs of these cannot be in one group of `triage`, with any of the policies. It shows that nothing is broken. It does not show how often two bugs of a real program share a group.
- **The third claim has the same limit.** A result with the same signature almost always has the same label in set B, and in set A only `neighbours.c` has another bug to go to.
- **The second claim is the one that the data could have refuted**, and other policies come close to it or fail it.
- The planted bugs are small programs that were written for this, with two ways to reach each bug.
- The bugs of set B are old, and most of the libraries have one that is known. What is not a CVE has no truth.
- There is one compiler, clang 23. The libraries were built at one optimization level, `-O2`, and with one sanitizer, AddressSanitizer.
- All the inputs come from one fuzzer, and many of them from the same few ancestors. 1712 inputs of cJSON are not 1712 independent trials.
- **Not all the inputs can be made again exactly.** The first campaign of each target was run twice. Fifteen of the seventeen were equal byte by byte. libxml2 and OpenSSL were not: their trace [changes between runs](reproducibility.md#with-coverage) of one input.

The numbers are in [`bench/triage/results`](../bench/triage/results), with the label, the group and the cluster of each input, and no input. [`bench/triage`](../bench/triage/README.md) has the commands.

## What this does not tell

- **How many bugs there are.** A group is a guess. Two bugs of the same kind in the same functions are one group, and one bug that is reached through other functions is several. The [planted bugs](../targets/README.md#planted-bugs) show that the rules work on small programs, where both ways to reach a bug pass through the same functions. On nine known bugs of real libraries the groups [were right too](#how-good-the-grouping-is), but those could not show two bugs in one group.
- **Whether a bug can be exploited**, or how bad it is for whoever uses the program.
- **Where the mistake is.** The first frame is where it was noticed. A corrupted heap is often noticed far from the write that broke it.
- **Anything about a timeout.** All of them are one group, because there is no stack to compare.
- **Much about a crash without a sanitizer.** Only the signal is known, so all the crashes with SIGSEGV are one group. Build the target with `--asan` or `--ubsan` for the triage.
- **The truth, if the target lies.** It writes the report, so it chooses the kind, the frames and with them the group and the class. [What a target can do to its own triage](threat-model.md#what-the-triage-opens) is in the threat model.
- **Whether a crash that did not happen again is not a bug.** Each input is run once. A crash that depends on chance, on time or on the inputs before it can stay away.
- **Whether a smaller input still has the same bug.** `tmin` knows that the signature is the same, and a signature is a guess.
- **Whether two builds have the same bug, without names.** A frame without a name is an offset, which changes when the program is built again. The names of `llvm-symbolizer` do not. The same crash with names and without them has two signatures.
