---
status: accepted
date: 2026-12-27
---

# Record what the target compares in a sealed log that the fuzzer arms

## Context and Problem Statement

A comparison with a magic number of four bytes stops a fuzzer that only sees edges: no random change passes it, and no part of the way is news. If the fuzzer knows both sides of the comparison, it can look for one of them in the input and write the other one there. RedQueen described it and the CMPLOG of AFL++ does it ([ADR 0003](0003-aflpp-as-design-reference.md)). This record is about the lower half: how the operands reach the fuzzer. What a campaign does with them comes later.

The target writes this log, and it is hostile ([ADR 0009](0009-target-is-hostile.md)). It has more structure than the counts, so a careless reader has more ways to go wrong.

How are the comparisons seen, where are they written, who decides when, and how many are kept?

## Decision Drivers

* The fuzzer must not believe any number that the target wrote, and must not reserve memory because of one.
* A target without the log must cost and do exactly what it did.
* Most executions do not need the log, so it must cost little when nobody asks.
* The same input must give the same log, in every executor and at every address.
* The compiler is a stock clang ([ADR 0004](0004-instrumentation-with-stock-clang.md)), from version 14 on.

## Considered Options

For the calls that compare bytes:

1. Wrap them at link time, with `--wrap` of the linker and `-fno-builtin-*`
2. The weak hooks of the sanitizers, `__sanitizer_weak_hook_memcmp` and the others
3. Define `memcmp` and the others in the runtime
4. Replace the names with macros in a header that is included everywhere

For a target that has the log:

1. A flag in the header of the coverage region
2. Version 3 of the protocol

For a comparison that is wrong in the log:

1. Refuse the log
2. Leave that record out and count it

## Decision Outcome

**`--wrap` and `-fno-builtin-*`.** The hooks of the sanitizers are only called in a program with AddressSanitizer or another one that intercepts these functions, and splicefuzz also fuzzes programs without. A definition of `memcmp` in the runtime has to compare too, and collides with a static C library and with the interceptors of AddressSanitizer. A header changes what the program is compiled from. The linker does it in one place and works with every sanitizer, with C and C++, and with static programs. Without `-fno-builtin-*`, clang replaces a call with a constant size by a few instructions, and the call is never seen.

**A flag, and no new version.** An older reader refuses a flag that it does not know, by name, so nothing is misunderstood. A target without the log is byte by byte what 0.5.0 linked, and both versions of the program run it.

**Leave the record out and count it.** A target that is killed at its deadline can be in the middle of a record. The header is another matter: if it is wrong, there is no reason to believe what comes after it, and the whole log is a typed error.

The rest follows from those:

* **The fuzzer arms the log for each input**, with a number in the region that it writes while nobody runs an input. A hook that is not armed loads a pointer and compares it with zero.
* **All modes start to record at the same point**, after the start of the program. The logs of a new process, a child and a persistent child are equal, and what the program compares only once, before its first input, is in none of them.
* **A place is a module and an offset**, as in the table of addresses, and not a hash of an address: it needs no name of its own, it cannot collide, and a symbolizer knows it.
* **Equal comparisons are kept once.** A loop that looks for a byte fills no log by itself.
* **The runtime takes no lock and waits for nobody.** A comparison that comes during another one is lost and counted, so a signal handler cannot stop the program.

### The bounds

Every number was chosen with the four libraries of [`bench/cves/`](../../bench/cves). A campaign of 100 000 executions gave the inputs, and [`comparisons.py`](../../bench/speed/comparisons.py) counted what each of them compares with bounds so high that hardly anything was lost: 32 768 records, 16 384 places, and 1024 records for a place ([`2026-12-27-comparisons-wide.json`](../../bench/speed/results/2026-12-27-comparisons-wide.json)). The columns have the middle, 90 % and the most of the inputs of a library.

| Library | Inputs | Comparisons | Places | Records |
| --- | --- | --- | --- | --- |
| c-ares | 29 | 154, 887, 6 157 | 15, 18, 18 | 55, 103, 267 |
| md4c | 1027 | 1 729, 17 955, 431 661 | 148, 199, 274 | 615, 1 632, 12 381 |
| oniguruma | 812 | 2 116, 14 355, 37 105 859 | 107, 253, 331 | 624, 1 666, 14 264 |
| libxml2 | 833 | 2 428, 12 692, 3 416 960 | 347, 425, 495 | 942, 1 615, 15 119 |

The same script then took such logs again and cut them at lower bounds ([`2026-12-27-comparisons-bounds.json`](../../bench/speed/results/2026-12-27-comparisons-bounds.json)). Both runs need a program with those raised limits, which are constants in `layout.rs`: [`bench/README.md`](../../bench/README.md#speed) says how. A place of one input loses something if it has more different records than the bound. The last column is the inputs that would have more than 4096 records if a place that is not a `switch` could have 1024:

| Library | Inputs | Places that lose with 4, 8, 16 | `switch` that lose with 32, 64 | Inputs above 4096 |
| --- | --- | --- | --- | --- |
| c-ares | 29 | 1.0 %, 0.0 %, 0.0 % | 6.2 %, 1.6 % | 0 |
| md4c | 1027 | 8.3 %, 4.9 %, 2.7 % | 7.4 %, 2.7 % | 43 |
| oniguruma | 812 | 7.1 %, 4.2 %, 2.6 % | 22.7 %, 6.5 % | 5 |
| libxml2 | 840 | 7.5 %, 3.6 %, 1.1 % | 8.2 %, 3.2 % | 8 |

* **8 records for a place.** In each library a place has 1 record in the middle, and nine of ten have at most 4. With 8, at most 5 % of the places lose something, and with 16, at most 3 %. Without this bound some inputs fill the log, and then one loop at the start can take the room of all that comes later.
* **64 records for a `switch`**, because one value makes as many records as there are cases. With 32, up to 23 % of them lose something, and with 64, up to 7 %.
* **4096 records.** With the two bounds above, the input with the most has 1657 in these runs. The rest is for larger programs. The log has 384 KiB, which the fuzzer clears and copies for each input that asks, and only then.
* **2048 places**, half as many as records. The most was 495 in these runs. A table with twice as many slots finds a place in a few steps.
* **32 bytes for an operand.** In md4c and libxml2 no record of a call has an operand longer than 16 bytes, and oniguruma made no such call. In c-ares, 9 of 26 have one that is longer than 32. There the first 32 are kept, with a mark, and for memory the real length too. With 32, a record is 96 bytes.

With these bounds no input of the four libraries fills the log or has too many places. What is dropped is dropped because its place is full ([`2026-12-27-comparisons-count.json`](../../bench/speed/results/2026-12-27-comparisons-count.json)):

| Library | Inputs | Records | Dropped |
| --- | --- | --- | --- |
| c-ares | 29 | 55, 103, 215 | 0, 0, 274 |
| md4c | 1027 | 528, 875, 1 599 | 142, 3 784, 175 670 |
| oniguruma | 812 | 384, 784, 1 268 | 371, 4 252, 2 379 597 |
| libxml2 | 819 | 806, 1 132, 1 657 | 125, 1 695, 711 448 |

The campaign of libxml2 is not the same one each time, so its inputs and its numbers change from one run to the next, also the highest ones. A dropped comparison counts each time that it is made, also if it is the same one again.

### Consequences

* Good, because the edges of a program that calls none of the six functions are the same with `--cmp` and without.
* Good, because the reader is one pure function over a copy of a fixed size.
* Bad, because `-fno-builtin-*` changes the code of a program that does call them: a `memcmp` of four bytes is a call again. Such a program can have other edges with `--cmp`, and it is slower also when nobody asks.
* Bad, because the edges and the comparisons can come from the same binary only at that price. AFL++ builds two programs instead.
* Bad, because some comparisons are never seen:
  * the ones inside of shared libraries that were not built with `--cmp`, among them the C and the C++ library. `std::string::compare` that is not inlined is one;
  * a call from the same file that defines the function, if a program brings its own `memcmp`, because the linker has nothing to resolve;
  * comparisons of floating point numbers and of pointers, which clang does not report;
  * `memmem` and `strstr`, which look for one operand inside the other. Their records would mean something else, and nothing would use them yet.
* Bad, because a library with `--cmp` needs a program with `--cmp`: the functions that it calls are there.
* In a static program the calls of the C library itself are wrapped too, and appear as comparisons of the program.
* An operand that is an address is another number in each run. Clang reports a pointer that was converted to an integer.

### Confirmation

`crates/splicefuzz-proto/tests/suite/log.rs` has every refusal of the reader, and `fuzz/fuzz_targets/comparison_log.rs` fuzzes it. `testing/e2e/tests/suite/comparisons.rs` compares in every way with five builds of the same program, and attacks the log from inside the target with the three executors. The contract battery asks every executor for the comparisons, and `every_executor_tells_the_same_comparisons` compares them.

**Note of 0.6.0 (2026-12-27).** `splicefuzz fuzz` uses the log with `--cmp` or `--auto-dictionary`, [once for each entry](../architecture.md#input-to-state). Two things that this record says about the runtime decide what the campaign can do with it. A `memcmp` of any length is a record of bytes, so one stage serves all of them. And the compiler says which operand is a constant, so a [dictionary](../architecture.md#the-words-of-the-target) can be made of those alone. An address among the operands is left out by its range. The runtime cannot do that, because `showmap --cmp` shows everything.
