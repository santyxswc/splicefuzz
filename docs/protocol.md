# The protocol between the fuzzer and the target

A target that is built with [`splicefuzz cc`](cli.md#splicefuzz-cc) has a small runtime in it. The runtime counts which edges of the program an input reaches, in memory that the fuzzer owns. This document says what is in that memory, in which order things happen, and what each side may believe.

This is version 1 of the protocol. It has only shared memory: there is no channel for messages, and each execution is a new process. Messages are planned for v0.4.0.

On the side of the fuzzer, `ForkExec` uses it for [`fuzz`](cli.md#splicefuzz-fuzz) and [`showmap`](cli.md#splicefuzz-showmap).

The one definition of every number here is the crate [`splicefuzz-proto`](../crates/splicefuzz-proto/src/layout.rs). `cargo xtask proto-header` writes the C header of the runtime from it, and CI fails if the two differ.

## Guards and positions

Clang puts a *guard*, a number of 32 bits, at each edge of the program ([ADR 0004](adr/0004-instrumentation-with-stock-clang.md)). The runtime gives the guards the numbers 1, 2, 3 and so on, in the order in which their modules register ([ADR 0005](adr/0005-numbered-guards-and-exact-map.md)). A module is the program itself or a shared library. The number of a guard is its position in the map, so two edges never share one.

Position 0 is for guards without a position of their own.

## The variables

| Variable | Value |
| --- | --- |
| `SPLICEFUZZ_MAP_FD` | Number of the descriptor of the coverage region, in decimal |
| `SPLICEFUZZ_TABLE_FD` | Number of the descriptor of the table of addresses, in decimal. It is optional, and is only looked at if there is a coverage region |

Each descriptor is a memory file (`memfd_create`) that the fuzzer made. It must be open for reading and writing, and have the seals `F_SEAL_SHRINK`, `F_SEAL_GROW` and `F_SEAL_SEAL`. With the first two, neither side can get a SIGBUS from the other. The third one keeps a target from adding a seal against writing, which would leave the next target without a map.

The runtime maps each file, closes the descriptor and leaves the variable empty. The program then gets the same numbers of descriptors as without a fuzzer. A program that the target executes finds no region: its guards would have the numbers of other edges. A child made with `fork` keeps the map and counts in it.

An empty variable is the same as none.

## The coverage region

Numbers have the byte order of the machine. Both sides always run on the same one.

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Magic number: the bytes `splcfmap` on a little-endian machine |
| 8 | 4 | Version of the layout: 1 |
| 12 | 4 | Flags |
| 16 | 4 | Guards of the modules loaded at the start, also those without a position |
| 20 | 4 | Guards of the modules loaded later. None of them has a position |
| 24 | 8 | Not used |
| 32 | 4064 | Not used. A reader ignores it |
| 4096 | the rest | One byte for each position, from position 0 |

| Flag | Meaning |
| --- | --- |
| 1 | The map is fixed: every module loaded at the start has registered |
| 2 | An instrumented module was loaded after that, with `dlopen` |
| 4 | The region has no position for some guards |
| 8 | There are more than 256 instrumented modules. The guards of the rest have no position |

A region for *n* guards has 4096 + *n* + 1 bytes. A region of exactly 4096 bytes asks for a greeting.

A count goes from 0 to 255 and stays there. Two threads that hit the same edge at once can lose a hit.

The fuzzer clears the header and the counts before each execution.

## The table of addresses

It says where each guard is, for a person or a symbolizer. It has 64 + 16 × *n* + 256 × 1024 bytes for *n* guards.

The header:

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Magic number: the bytes `splcftab` on a little-endian machine. It is written last |
| 8 | 4 | Version of the layout: 1 |
| 12 | 4 | Flags. 1: the table is too small for the guards, and has no modules. 2: more than 256 modules are loaded, and the rest are missing |
| 16 | 4 | Number of guards |
| 20 | 4 | Number of modules |
| 24 | 40 | Not used |

Then an entry of 16 bytes for each guard, from guard 1:

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Address of the edge in the process, or 0 if it is not known |
| 8 | 4 | Flags. 1: the edge is the start of a function |
| 12 | 4 | Not used |

Then a record of 1024 bytes for each module that is loaded, also those without instrumentation, in the order that `dl_iterate_phdr` gives:

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Load bias: what was added to the addresses of its file |
| 8 | 8 | First address |
| 16 | 8 | Address after the last one |
| 24 | 4 | Length of the path |
| 28 | 4 | Flags. 1: the path was longer, and its end is missing |
| 32 | 992 | Path, without a zero at the end. It is empty for the program itself |

The offset of a guard is its address minus the bias of its module. It does not change when the program is loaded somewhere else, and it is what `llvm-symbolizer --obj` expects.

An address is not known if some file of the module was compiled with the guards and without `pc-table`: nothing then says which addresses belong to which guards.

## The order of events

1. **The greeting.** The fuzzer starts the target with a coverage region of 4096 bytes. The runtime counts the guards of every module loaded at the start, writes the header and calls `_exit(0)`. **`main` does not run**, and no input is needed. The fuzzer gives it a deadline and ends what it left running, as in an execution.
2. If the fuzzer wants the table, it sends another greeting with a table of the right size.
3. The fuzzer creates a region with a position for each guard, within a maximum of its own.
4. For each execution it clears the region, starts the target with it, waits for the end, ends every process that the target left, and then takes the counts. It takes them also if the header is missing or damaged. If a process could not be ended, the next execution gets a new region, because the old one may still have a writer.

Inside the target:

1. The constructors of the shared libraries run first. Each instrumented one registers its guards, and they get their numbers. The first one that registers makes the runtime read the variables, so the constructors of the libraries are counted too.
2. The guards of the program register. Clang does it in a constructor with the priority 2.
3. The constructor of the runtime, with the priority 101, completes the table and fixes the map. In a greeting, the process ends here. **The constructors of the shared libraries have already run in a greeting**, and those of the program with a priority below 101. The other constructors of the program have not.
4. The other constructors of the program and `main` run. A module that registers from now on is late: its guards stay at 0.

Whatever ends the process, the counts are already in the memory of the fuzzer. A crash, `_exit` and SIGKILL lose nothing.

## Without a fuzzer

Without the variable, every guard stays at 0 and counts in one private byte. The program does the same as without instrumentation, only slower.

If the variable is there and the region cannot be used, the runtime writes one line to the standard error, `splicefuzz: ignoring SPLICEFUZZ_MAP_FD: ` and the reason, and goes on as if there were none. The fuzzer then finds no magic number.

## What each side may believe

**The runtime believes the fuzzer**, once the file has the three seals and at least the size of a header. It writes nothing to a file without them.

**The fuzzer believes nothing.** The target can write anything in both regions, at any moment, also after it has ended, if a process that it started is still alive. So:

- The fuzzer never has a reference to the shared memory. It copies the bytes and looks at the copy.
- Each number is checked before it is used, and a violation is a typed error of `splicefuzz-proto`, never a verdict about an input.
- A target can lie. It can hide edges, invent them, or say that it has fewer guards than it has. The campaign then wastes time, and nothing else is at risk.

| What the fuzzer finds | What it means |
| --- | --- |
| No magic number | The target was not linked with `splicefuzz cc`, or ended before the runtime started, or something wrote over the header |
| Another version | The target was built with another version of `splicefuzz cc`. It has to be built again |
| A flag that is not defined | Something wrote over the header |
| A greeting that is not fixed | The program ended in a constructor of a library, before the runtime had seen all the modules |
| No guards | Only the link used `splicefuzz cc`, and no code was compiled with it |
| More guards than the maximum | The program is too large for the limit of the fuzzer, or it lies |
| A table for another number of guards, with too many modules, cut short, or with an address outside every module | The target wrote over it, or loads other modules each time |
| A region with counts and no valid header, after an execution | The target wrote over the header. The counts are used as they are |

## Changes of the layout

A reader refuses every version that is not its own. The version changes when a reader of the old layout would misunderstand the new one. The fields that are not used are written as zeros or not at all, and a reader ignores them, so they can get a meaning together with a new flag and a new version.
