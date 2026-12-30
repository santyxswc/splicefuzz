# Architecture decision records

Decisions that shape splicefuzz, written in the [MADR](https://adr.github.io/madr/) format. Each record states the problem, the options that were considered, the choice and what it costs.

| ADR | Decision |
| --- | --- |
| [0001](0001-scope-of-1-0.md) | Limit 1.0 to C and C++ targets with source code, on Linux x86-64 |
| [0002](0002-own-engine-instead-of-libafl.md) | Write the engine instead of building on LibAFL |
| [0003](0003-aflpp-as-design-reference.md) | Use AFL++ as a design reference and never as a source of code |
| [0004](0004-instrumentation-with-stock-clang.md) | Instrument targets with the SanitizerCoverage of stock clang |
| [0005](0005-numbered-guards-and-exact-map.md) | Number the edges and keep their counts in a sealed map of exact size |
| [0006](0006-target-runtime-in-c.md) | Write the runtime that is linked into the target in C |
| [0007](0007-unsafe-in-one-crate-and-pure-crates.md) | Confine unsafe code to one crate and build the engine without the standard library |
| [0008](0008-documentation-tags-inside-rustdoc.md) | Document code with explicit tags inside rustdoc comments |
| [0009](0009-target-is-hostile.md) | Treat the target as hostile: separate privileges and judge a copy of the map |
| [0010](0010-one-platform-now-seams-for-the-others.md) | Support Linux only in 1.0 and keep the seams open for other platforms |
| [0011](0011-development-tools-in-containers-without-network.md) | Run every development tool in a container without network access |
| [0012](0012-two-pipes-to-a-forkserver.md) | Talk to a forkserver, and to its persistent child, through two pipes |
| [0013](0013-comparison-log.md) | Record what the target compares in a sealed log that the fuzzer arms |
| [0014](0014-crash-signature.md) | Tell crashes apart by the kind of error and three functions of the program |
| [0015](0015-launcher-of-the-target.md) | Start the target through a launcher that is this program again |
| [0016](0016-landlock-for-the-target.md) | Deny files, the network and signals to the target with Landlock |
| [0017](0017-confined-engine-and-auxiliary-process.md) | Confine the fuzzer itself, and start the target from another process |
| [0018](0018-checkpoint-as-a-memento.md) | Go on with a campaign from a memento of the engine, and take back what came after it |
| [0019](0019-missed-mutants-fail.md) | Fail a change when no test notices a mutant of it |

A record is not edited once accepted, except to fix errors. A dated note at its end can say how a version built what the record left open, or what it does not have yet. A decision that changes gets a new record that supersedes the old one.

Several records cite measurements taken before the design was fixed. They were made on 2026-12-24 with small C programs that contain no code of this project, on the development machine: a Ryzen 7 5700G with Linux 7.3.9 and clang 23.1.7. The machine was busy with other work and its frequency governor was `powersave`, so the orders of magnitude and the ratios between variants are useful and the exact figures are not. Each measurement will be repeated on an idle machine when the part that depends on it is built, and published in `docs/performance.md`.
