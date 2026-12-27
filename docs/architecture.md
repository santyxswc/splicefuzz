# Architecture

This document describes the code that exists and the rules it is checked against. What is planned is marked as planned.

## What exists

| Crate | Layer | Contents |
| --- | --- | --- |
| [`splicefuzz-core`](../crates/splicefuzz-core) | `pure` | `Verdict` and `Signal`: what one execution of the target ended as. `Escaped`: bytes that the target controls, made safe to print. `coverage`: what an execution reached, and whether it is new, described [below](#how-coverage-is-judged). `rng`: the random generator, with a stream for each consumer. `mutation`: changes to an input as data, and `apply`, which performs them. `lineage`: where an input comes from, and the text record that says it |
| [`splicefuzz-engine`](../crates/splicefuzz-engine) | `pure` | `Executor`: the port through which a target is run. `repro`: runs it once and reads its report. `campaign`: the loop of the fuzzer, which decides what is a finding, which ones are saved and which inputs are kept. It uses coverage if the executor reports it. `showmap`: runs the target once and says which positions it reached and where they are, through the port `Symbolizer`. The ports it needs are described [below](#how-a-campaign-runs) |
| [`splicefuzz-mutators`](../crates/splicefuzz-mutators) | `pure` | `Havoc`: a mutator that performs a random number of random operations |
| [`splicefuzz-triage`](../crates/splicefuzz-triage) | `pure` | `parse_asan`: the parser of AddressSanitizer reports, which are text that the target writes. `parse_symbols`: the parser of the answers of `llvm-symbolizer`, whose names come from the target |
| [`splicefuzz-proto`](../crates/splicefuzz-proto) | `pure` | What the fuzzer and the runtime inside the target share: the layouts, `decode_greeting` and `AddressTable`, which read what the target wrote, the messages of the channel with the order in which they may come (`Dialogue`), and the C source of the runtime. It is specified in [`protocol.md`](protocol.md) |
| [`splicefuzz-os`](../crates/splicefuzz-os) | `system` | Sealed memory files, `SharedRegion`, the memory that a target writes, `InputRegion`, the memory from which it reads its input, `Channel`, the pipes to a target that stays alive, starting and ending processes, reading files that can be traps, open directories in which files appear whole or not at all, the signals that ask for a stop, random numbers of the system, and facts about the host |
| [`splicefuzz-exec`](../crates/splicefuzz-exec) | `adapter` | `ForkExec`: an executor that starts a new process for each input, and reads its coverage if it is asked to. `Session`: a target that stays alive and creates its own children, described [below](#a-target-that-stays-alive). `LlvmSymbolizer`: the `Symbolizer` of the engine, as another process. The options of the sanitizers |
| [`splicefuzz-store`](../crates/splicefuzz-store) | `adapter` | `load_seeds`: reads a directory of seeds with traps in it. `Queue` and `Campaign`: the `Corpus` and the `FindingSink` of the engine. `OutputDirectory`: reads the [output directory](output-directory.md), and rebuilds a saved input from its seed |
| [`splicefuzz-monitor`](../crates/splicefuzz-monitor) | `adapter` | `JsonLines`: an `EventSink` that writes the [log](output-directory.md#the-log) of a campaign. `json`: the parts that all JSON outputs have in common |
| [`splicefuzz`](../crates/splicefuzz) | `app` | The facade: `cc`, `fuzz`, `showmap`, `lineage`, `repro` and `doctor`, one function for each use case, and their serialized form |
| [`splicefuzz-cli`](../crates/splicefuzz-cli) | `app` | The program `splicefuzz`: arguments, text output and exit codes. It is described in [`cli.md`](cli.md) |
| [`splicefuzz-contract`](../testing/contract) | `tool` | The tests that every executor has to pass, described [below](#what-every-executor-guarantees), with the table of the target that they use; and `ports`, the tests that every `Corpus` and every `FindingSink` has to pass |
| [`splicefuzz-e2e`](../testing/e2e) | `tool` | Tests that run the C programs of [`testing/programs`](../testing/programs) through the executor and the facade, and two that kill a process while it creates a campaign or stores findings and entries |
| [`splicefuzz-synthetic`](../testing/synthetic) | `tool` | `SyntheticTarget`, an executor that is a table and not a process, and the other ports of a campaign in memory. The table can have coverage: a word that is compared byte by byte, loops, and positions that change between runs. Its own tests are those of `campaign` |
| [`xtask`](../xtask) | `tool` | The checks described below |

The tests of the program itself are in [`crates/splicefuzz-cli/tests`](../crates/splicefuzz-cli/tests) and not in `testing/e2e`: cargo tells only the tests of the same package where a binary is. They take the compiled programs from `splicefuzz-e2e`. They are also apart because they start processes with the standard library, which the sweep of an executor in the same process would kill. The tests of the executor with the memory that a target shares are in `testing/e2e` too. Those of the runtime alone, and those of `Session`, are in [`crates/splicefuzz/tests`](../crates/splicefuzz/tests), because they start targets with the `system` crate, which a `tool` crate may not use.

The tests of `campaign` are in [`testing/synthetic`](../testing/synthetic) and not in the engine. They need a mutator, which depends on the engine, and ports that use the standard library, and a pure crate may not have either, in its tests too. `cargo test -p splicefuzz-engine` therefore does not run them.

The program has seven commands, and each one is a function of the facade, which `cc` and `c++` share. They compile a target [with the instrumentation](#how-a-target-reports-its-coverage). `fuzz` runs a [campaign](#how-a-campaign-runs) and leaves an [output directory](#how-a-campaign-is-stored). `lineage` rebuilds one input of that directory. `repro` runs a target once. `showmap` does too, and lists [the edges that it reached](#how-an-edge-gets-a-name). `doctor` looks at the host. `fuzz` is guided by the coverage of the target, unless it is told to be blind. [`roadblocks.md`](roadblocks.md) has measurements of what that buys.

## How a target is run

`ForkExec` runs the target once for each input:

1. The input is copied to a memory file, which is then sealed. The target reads it as its standard input or through a path, and cannot change it.
2. A second memory file, of fixed size, receives the standard error. What does not fit fails to be written, and nobody has to read while the target runs. The standard output is discarded.
3. The new process gets its own process group. Before it executes the program, it asks the kernel to kill it when the fuzzer ends, gives up the right to gain privileges, limits its core dumps if it was asked to, and marks every descriptor it was not given to be closed. Its environment has only what the caller passed and the options of the sanitizers.
4. The process executes the program itself, without `execvp`. That function gives a file that is not a program to a shell, whose exit code would look like a verdict.
5. The fuzzer waits with a deadline. At the end, whatever it was, the process group is killed while the target is still a zombie, so that its number cannot belong to another process.
6. Descendants that left the group are adopted by the fuzzer, which kills every child that it did not start itself. A process that uses `ForkExec` must therefore not start others by any other means.

With coverage, the target also gets a descriptor of the memory in which it counts, and there is more to do. Before the first run, a greeting asks how many edges the target has. Before the step 3, the header of that memory is cleared. After the step 6, when no process of the target is left, the counts are copied out and the memory is left with zeros. [Below](#how-the-executor-reads-the-map) are the details.

`fuzz` does this for every input, always without core dumps and without a symbolizer, and never reads the report: it only stores the start of it. `repro` does it once, and suppresses the core dump with `--no-core`. It then looks for an AddressSanitizer report in the standard error, whatever the verdict is, and compares the two. A target that completed and left a report is neither clean nor a finding. The process number in the report is compared with the one that was started.

A target that could not be started is an error and never a verdict. Nothing of this confines the target. Without a PID namespace, which is planned for v0.8.0, two gaps remain: if the fuzzer is killed, the target dies and its descendants may not; and a target that creates processes fast enough can outrun the cleanup, which then says that it is not complete.

## A target that stays alive

**No command uses this yet.** `splicefuzz fuzz` starts a process for each input. `Session`, in `splicefuzz-exec`, is what an executor will be built on.

The runtime of `splicefuzz cc` is also a forkserver ([ADR 0012](adr/0012-two-pipes-to-a-forkserver.md)). The target is started once, and it calls `fork` when it is told to. A program with its own `main` gets a child for each input. A harness of libFuzzer can also have a child that runs many. The messages, the order and the deadlines are in [`protocol.md`](protocol.md#the-channel). The parts are these:

- **The rules are pure.** `Dialogue` in `splicefuzz-proto` knows which report may come after which command. It has no input or output and no clock, so its tests try every order of messages up to twelve steps, and it is fuzzed.
- **The waits are in one place.** `Channel` in `splicefuzz-os` waits for a whole message, for the end of the process that was started or for the deadline, and never writes more than fits.
- **The states are types.** `Launched::start` starts the target, `greet` gives a `Greeted`, and `forking` or `persistent` gives a `Session` of that mode. An input before the hello, or a persistent child in the wrong mode, does not compile. Inside a session the state is a value, and a command out of its turn is an error that changes nothing.
- **An outcome is what the target says**, except for a timeout. A violation of the protocol is an error with its name, and never an outcome. After either, everything of the target is killed, and the session only gives what the last input left.
- **The cleaning is the one of `ForkExec`**, with a difference: the process group has the forkserver in it, so it is killed only at the end. What an input leaves is found among the children that this process adopted, after each child that ends and every 100 inputs of a persistent child.

**What it costs.** One processor of the same machine, with clang 23, on 2026-12-26. Other programs were running, and the load average of the last minute was between 12 and 19 on 16 threads. The counts are taken after each input (`target/release/examples/session`, of `splicefuzz-exec`):

| Target | New process | A child for each input | One child for all |
| --- | --- | --- | --- |
| A harness that does nothing | 1608 µs | 241 µs | 9.8 µs |
| [`harness.c`](../testing/programs/harness.c) | 1422 µs | 248 µs | 10.0 µs |
| The same with AddressSanitizer | 4737 µs | 1456 µs | 10.1 µs |
| [`session-main.c`](../testing/programs/session-main.c), with its own `main` | 1349 µs | 253 µs | — |

Starting a session and ending it takes about 0.8 ms, and 3.8 ms with AddressSanitizer. Looking for processes that were left takes 12 µs, which is more than an input of a persistent child, and that is why it is not done after each one. About half of the time of a new process is not the process: `ForkExec` reads all of the file for the standard error, which has 1 MiB, also when it is empty. With a file of 4 KiB the first number is 731 µs.

## How a target reports its coverage

`splicefuzz cc` compiles a target with the instrumentation of clang and links a runtime in C, of about 1200 lines with its comments ([ADR 0006](adr/0006-target-runtime-in-c.md)). The runtime is inside the crate `splicefuzz-proto`, so that it is part of the package that is published, and the wrapper compiles it for each program. The runtime counts the hits of each edge in memory that the fuzzer owns. [`protocol.md`](protocol.md) says what is in that memory and in which order things happen.

These are its parts:

- **The wrapper.** A function without effects turns the arguments of the user into a plan: what is added, whether the runtime is needed, and which options choose the machine. The rest of `cc` does what the plan says.
- **The runtime.** It uses no heap and no stdio, it has no lock that anybody waits for, and it remembers up to 256 modules. The function that clang calls at each edge has 8 instructions on x86-64 and no branch.
- **The memory.** `SharedRegion` owns a sealed memory file and its mapping. It never gives a reference to it: `copy` and `take` read it with volatile accesses into a buffer of the caller ([ADR 0009](adr/0009-target-is-hostile.md)). `take` also leaves zeros, 8 bytes at a time, and does not write words that are zero already.
- **The decoders.** They read a private copy and believe no number in it. They are fuzzed.

### How the executor reads the map

`ForkExec` has a setting for the coverage: none, or the guards of the target up to a maximum.

1. **The greeting is in the constructor.** `ForkExec::new` starts the target once with a region that only has a header, and checks the answer. So an executor that exists has a map of a known size, and a target that is not instrumented is refused before a campaign creates anything. The constructors of the libraries of the target run in a greeting, so it has the deadline and the sweep of an execution. No answer, a target that hangs or ends with a signal, another version, no guards and too many guards are different errors, and none of them is a verdict.
2. The region of the executions has the exact size. It is one for the whole campaign, and it is created again if the last sweep could not end every process, because one that is still alive could write in it.
3. Before each run, the header is cleared. After the run **and after the sweep**, when nobody is writing any more, the counts are taken into the trace, and the flags are read from a copy of the header.
4. What the region holds is the trace, also if the header is damaged. A target can lie about its coverage and nothing else.

Guards that came late, with a library that was loaded with `dlopen`, and modules that the runtime has no room for are no errors. The executor remembers them, and `fuzz` and `showmap` warn once.

### How an edge gets a name

`showmap` asks for the table of addresses with a second greeting. It says in which module each guard is, and its offset there, which does not depend on where the module was loaded.

`Symbolizer` is a port of the engine: it is given the path of a module and some offsets, and gives a name and a line for each one. The adapter runs `llvm-symbolizer` once for each module. It has an empty environment, so it asks no server about the target. The path of the module comes from the memory that the target wrote, so it must be an absolute path to a regular file, and it is an argument of its own and never part of a command for a shell. The answer has a maximum of 64 MiB, all the modules together have one deadline, and a pure and fuzzed parser reads it. If anything of this fails, the offsets are still there, with a warning.

### What it costs

Measured with clang 23 on one machine. `take` with 2 % of the bytes not zero, against a pass byte by byte over private memory (`./dev.sh cargo run --release --package splicefuzz-os --example take`):

| Size of the map | `take` | Byte by byte |
| --- | --- | --- |
| 4 KiB | 0.36 µs | 1.05 µs |
| 64 KiB | 4.9 µs | 17 µs |
| 1 MiB | 87 µs | 289 µs |

Processes per second of a small target on one core, one process for each input (`./dev.sh taskset -c 0 cargo run --release --package splicefuzz --example executions`): 1608 plain, 1542 instrumented without a map, and 1525 instrumented with a map that is taken each time. A whole campaign with coverage has about 3 % fewer executions per second than a blind one on the target of the [roadblocks](roadblocks.md#what-these-numbers-do-not-say).

## What every executor guarantees

The trait `Executor` says which functions there are. These ten points say what they mean, so that one executor can replace another:

1. **Verdicts.** An exit code, a signal and a deadline each give their own verdict. A target that ends itself with SIGKILL crashed, and one that the executor killed at the deadline timed out. A target that could not be started is an error.
2. **The input is the input.** The target receives exactly the bytes it was given, also when there are none.
3. **Independence.** The verdict does not depend on the executions before it.
4. **Deadline.** A target that does not end is stopped no earlier than the deadline and no later than two seconds after it, even if it ignores SIGTERM. Most of the two seconds is for a loaded machine. The time that the executor gives agrees with this.
5. **Diagnostics.** They are what the last execution wrote to its standard error, up to a limit, and nothing from earlier ones. Zeros at the end may be missing: `ForkExec` takes the length from the contents, and cannot tell them from what was never written.
6. **The input cannot be changed.** Whatever the target does to its input, the bytes of the caller and the next input are intact.
7. **Nothing is left behind.** When the executor returns, no process of the target is alive, also if it changed its session. A target that creates processes faster than they are killed is a known gap, and is not tested as solved.
8. **The trace has the length of the map.** After each execution the trace has exactly as many positions as `map_len` says, also after a crash or a timeout. An executor without coverage says zero and leaves the trace empty.
9. **The trace is of this execution.** It has no count of an earlier one, and nothing of what the buffer had.
10. **The same input has the same trace**, if the target is deterministic.

The tests are in [`testing/contract`](../testing/contract), as a function that takes any executor. The target is [`contract.c`](../testing/programs/contract.c), whose first input bytes say what it does, and the same table is there as data, with the expected results. `ForkExec` runs the cases in [`testing/e2e`](../testing/e2e/tests/contract/main.rs), with the input as standard input and as a path. Without coverage it skips the cases of the points 9 and 10. With coverage, on the same program compiled with `splicefuzz cc`, it skips none. The synthetic target follows the table, with coverage, and skips the cases that only mean something for a process. The report names each skipped case with the reason, and a test fixes the list. Other tests run the cases on executors that are wrong on purpose, and check that the right ones fail.

## How an input is repeated

These parts exist so that a campaign can be run again with the same result, and so that an input can be rebuilt without running the campaign. What that promises to a user, how to check it and where it ends are in [`reproducibility.md`](reproducibility.md).

**Random numbers.** The generator is xoshiro256++, seeded through SplitMix64 ([ADR 0002](adr/0002-own-engine-instead-of-libafl.md)). A campaign has one seed and `Streams` gives each consumer its own generator, 2^128 steps after the previous one, so one more draw in one place does not change what the others get. A generator cannot be cloned: using the same stream for two consumers does not compile. The values of a seed do not change between releases, and a table in the tests holds them.

**Mutations.** A `MutationOp` has all its parameters, so performing it needs no random numbers. A mutator draws an operation, performs it with `apply` and records it. Rebuilding an input calls the same `apply` with the recorded list. It is strict: an operation that does not fit the input, or would make it longer than the maximum, is an error and changes nothing.

**Lineage.** `encode` writes where an input comes from as text: a seed, or the number of its parent and one operation on each line. Each lineage has one text, and `decode` refuses any other. A record can come from somebody else's directory, so the decoder has limits and is fuzzed. The grammar is in the documentation of the module [`lineage`](../crates/splicefuzz-core/src/lineage.rs).

A stored list of operations rebuilds its input in later versions too. Running a campaign again from its seed needs the same version, because the mutator can change.

## How coverage is judged

The target counts how many times it passed through each of its edges, one byte for each. That is a trace. The module [`coverage`](../crates/splicefuzz-core/src/coverage.rs) of `splicefuzz-core` says whether a trace has something new. It knows nothing about where the trace comes from: a position is only an index.

**The state of a trace is in its type.** An executor fills a `Trace<Raw>`, which has counts. `classify` turns it into a `Trace<Classified>`, in which each count is one bit, its bucket. Only a classified trace can be compared with what was seen: to compare counts does not compile. The buffer goes round, from the executor to the comparison and back, so an execution allocates nothing.

**Buckets.** Two counts of the same bucket are the same behaviour. There are two tables: `classic`, which is that of the original AFL and the default, and `v5`, that of AFL++ since its version 5.00c.

| Bit | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `classic` | 1 | 2 | 3 | 4–7 | 8–15 | 16–31 | 32–127 | 128–255 |
| `v5` | 1 | 2–3 | 4–7 | 8–15 | 16–31 | 32–63 | 64–127 | 128–255 |

**What is new.** `Seen` has the buckets that were seen at each position. A trace has nothing new, a new bucket of a known position, or a new position, in that order. Judging and merging go through the map 8 bytes at a time and skip the words that are zero. A fuzz target compares them with a version that looks at one byte at a time. Two maps of different lengths are an error and never a guess.

**Feedback.** The engine asks a port, `Feedback`, how new a trace is. The one that ships, `CoverageFeedback`, has three maps: for the executions that completed, for those that crashed and for those that timed out. What a crash reached is not news about an input that completes. A pair of feedbacks is a feedback, and the most novel answer wins. **Every trace that is judged is merged**, also if its input is not kept: a crash that is over the limit of its kind is not news when it comes again.

**Unstable positions.** A position that is not the same in two runs of one input says nothing about that input. Such positions are cleared from every trace before it is judged, so they are never new. They are found by [calibration](#how-a-campaign-runs).

## How a campaign runs

`campaign` is a function of the engine, so it cannot start a process, open a file, read a clock or ask the system for random numbers. It gets all of that through ports, which are traits:

| Port | What the campaign asks of it |
| --- | --- |
| `Executor` | How many positions its map has, and to run the target on an input and fill the trace with what it reached |
| `Corpus` | How many entries there are, the bytes of one, and to add one |
| `Feedback` | How new what an execution reached is. It is not asked if the executor reports no coverage |
| `Scheduler` | Which entry is mutated next. `Uniform` gives all the same probability |
| `Mutator` | To change a copy of it |
| `FindingSink` | To save a finding with its lineage |
| `EventSink` | Nothing: it is told what happens |
| `Clock` | How long the campaign has been running |
| `StopSignal` | Whether somebody wants it to end |

The engine defines one more port, `Symbolizer`, that only [`showmap`](#how-an-edge-gets-a-name) uses.

1. Every seed is run once, in order. One that crashes or times out is a finding and is not mutated. Its lineage names its own entry as the parent, with no operations, so it can be compared with it like any other finding. If none is left, the campaign ends with an error.
2. Until the budget is spent or a stop is requested, the scheduler chooses an entry, the mutator changes it, and the target runs on the result. A crash or a timeout is a finding. An input with which the target completes becomes an entry if it reached something new, and can be chosen from then on. Without coverage nothing says so, and it is forgotten.
3. The campaign returns a summary, which is also the last event.

An error of a port ends the campaign and is never a finding. A trace of another length than the executor had announced is such an error.

**An entry is calibrated when it enters**, if there is coverage: the seeds at the start, and the others when they are found. It is run until it was run 5 times in all, and the positions that differ from the first run are unstable from then on. A position that is reached half of the times looks stable in 5 runs once in 16, and each further run would halve that for the same price. What is missed has another chance with the next entry. These runs are executions like the others: they count for the budget and for the progress, and a stop is honored between them.

A calibration run that crashes or times out is a finding of that entry, with no operations, and goes the same way as the others. It ends the calibration, because its trace ends where the target died. The entry stays and can be mutated: it completed at least once, and the event of the calibration says what happened.

**Stability** is the part of the positions that were reached and are not unstable, in thousandths and rounded down. A low one means that the target depends on something other than its input.

**With coverage, a finding also has to be new**: it is saved only if it reached something that no finding with the same ending had, and then the rule below applies. The others are counted.

**Which findings are saved.** The same bug is found many times. Findings are put in buckets by how the execution ended: a timeout, or a crash with a given signal. A bucket takes each input once and 8 inputs by default, and the rest are counted and dropped. That counts too much, because different inputs can reach the same bug, and too little, because two bugs with the same signal share a bucket and the first can fill it. Grouping findings by cause is planned for the triage.

**What `splicefuzz fuzz` puts in the ports.** The function `fuzz` of the facade checks everything that can be refused before it creates the output directory. Then it calls `campaign` with `ForkExec`, the store, `CoverageFeedback`, `Uniform`, `Havoc`, the log, a clock, and a stop signal that the program sets when it gets SIGINT or SIGTERM. The handler of the signal only stores a flag, which is read before each execution. It works once: the same signal again has its usual effect. The line of progress for people is a second `EventSink`, in the program. An error of the log is reported at the end, because watching a campaign is no reason to lose it.

**When the clock decides.** The budget and the pace of the progress events are each a number of executions, in which the runs of the seeds and of the calibration count, or a duration. If both are executions, no decision looks at the clock, and that is what `--deterministic` asks for. A timeout is the one verdict that depends on time. The first one is announced in an event, and the summary says from which execution on the campaign may not [repeat](reproducibility.md).

## How a campaign is stored

`splicefuzz-store` implements two ports. `Campaign` is the `FindingSink`. `Queue`, which it gives, is the `Corpus`: it has the entries in memory, because one is read before each execution, and it is a value of its own because a campaign uses both ports at once. An entry that is added is written with its lineage before the campaign goes on, like a finding. The two values share the directory and the entries, so an entry can be the parent of a finding as soon as it is added. A test runs a whole campaign over the disk twice, compares the two directories, and rebuilds every finding. Another does it with coverage, and rebuilds the whole queue. The tests in `splicefuzz_contract::ports` run on this implementation and on the one in memory. The layout, and what a reader can rely on, are in [`output-directory.md`](output-directory.md).

**A kill leaves no half-written file.** `Directory::create_file` writes to a temporary name, syncs, and renames without replacing. A test kills a process 100 times while it stores findings and adds entries, and checks every file that has its final name. It does not simulate a power failure.

**A new campaign is synced once.** To wait for the disk at each of thousands of seeds would take minutes. They are written with `Directory::create_file_unsynced`, which leaves out the syncs, and one `syncfs` makes all of them durable. Only then `splicefuzz/format` is created, and a directory without it is refused. One call covers every file and directory, so none can be forgotten; the price is that it also waits for what other programs wrote to the same file system. Another test kills the process 40 times while it creates a campaign with 1000 seeds, and checks that the campaign is complete or refused.

**A path is resolved once.** The output directory is opened once, and everything else is relative to that descriptor, one name at a time and without following links. A link that somebody plants during the campaign is refused.

**What is read back is hostile again.** `rebuild` follows the lineage of an input to its seed, which can be many entries away, performs the operations with `apply`, and compares each step with the stored file.

## What a campaign costs

These numbers are from one machine on one day: a Ryzen 7 5700G with Linux 7.3.9 and the frequency governor `powersave`, on 2026-12-25, in the development container, which is limited to 4 processors. **Other programs were running on it**, and the load average of the last minute was between 2 and 7, on 16 threads. They were measured with version 0.2.0, which had no coverage: what it did is what `--blind` does now. They say what a fuzzer that starts a process for each input takes there, and nothing about how it compares with others. What coverage adds is at the end.

**Speed.** `splicefuzz fuzz`, from a release build, on [`planted-overflow.c`](../testing/programs/planted-overflow.c) compiled with `clang -O1 -g`. Three campaigns of 10,000 executions each, with `--seed 7` and one seed, `hello`:

| Target | Executions per second (one machine, under other load) |
| --- | --- |
| Without a sanitizer | 759, 782 and 796 |
| With `-fsanitize=address` | 226, 235 and 221 |

About three in ten of those executions crash, and a crash with AddressSanitizer writes a report. Another target gives other numbers.

**Executions until the planted bug.** With AddressSanitizer and the seeds 1 to 10, the first crash came at the execution 2 at the earliest and 13 at the latest, with a median of 2.5. The first execution is the one of the seed, so 2 is the first changed input. The number does not depend on the load. It is small because the bug is one operation away from the seed, and it says nothing about bugs that are not.

**Creating a campaign from 1000 seeds** of 31 bytes: 203, 211 and 203 ms, from the start of the program to its end, with one execution of `true` that took 2 ms (one machine, under other load, on ext4). Part of it is waiting for the disk, also for what other programs wrote.

**Size of the output directory.** After 5000 executions on 1000 seeds of 10 bytes, with 8 findings: 2028 files with 196 KB of contents, of which 111 KB are the log. They take 8.5 MB on the disk, because each small file takes a block of 4 KiB. With one seed and 10,000 executions there are 30 files, which take 168 KiB.

**What coverage adds.** These are from the same machine on 2026-12-26, with clang 23, also with other programs running:

- *In each execution*, the counts are taken from the shared memory: 0.36 µs for a map of 4 KiB, 4.9 µs for one of 64 KiB and 87 µs for one of 1 MiB ([above](#what-it-costs)). Starting a process takes hundreds of microseconds. On the target of the [roadblocks](roadblocks.md#what-these-numbers-do-not-say), a campaign has about 3 % fewer executions per second than a blind one: 823 against 851.
- *For each new entry*, calibration: it is run 5 times in all, which are 4 executions more than the one that found it. They count for the budget.
- *Once*, the greeting, which is one more start of the target.
- *On the disk*, two files for each entry, the input and its lineage. The campaign of the [README](../README.md#try-it), with 3 entries besides the seed and one finding, leaves 15 files, which take 108 KiB.

## Layers

Every crate of the workspace belongs to one layer. The layer says what the crate may do, and so what it may depend on. The reasons are in [ADR 0007](adr/0007-unsafe-in-one-crate-and-pure-crates.md) and [ADR 0010](adr/0010-one-platform-now-seams-for-the-others.md).

| Layer | Meaning | What is checked |
| --- | --- | --- |
| `pure` | Domain and logic: no operating system and no I/O | It has `#![no_std]`, inherits the lints of the workspace, has no build script, and depends only on `pure` crates, in its tests too |
| `system` | The only place where `unsafe` is allowed | At most one crate has this layer. Its lints are those of the workspace, except for `unsafe_code`, plus three that make every unsafe operation stand alone with its reason |
| `adapter` | Implements ports on top of `system` and the standard library | It inherits the lints of the workspace |
| `app` | The facade and the command line | It inherits the lints of the workspace |
| `tool` | Not shipped: `xtask` and crates for tests | It sets `publish = false` |

Inheriting the lints of the workspace means `unsafe_code = "forbid"`, which the compiler enforces.

**The dependency rule.** The root `Cargo.toml` has an entry for each crate, `[workspace.metadata.layers.<crate>]`, with its layer, the members it may depend on (`depends-on`) and the third-party crates it may use directly (`external`). A dependency that is not listed is an error, so a new one always shows in the diff of that file. Whatever the lists say, a `pure` crate never depends on another layer, and only `adapter` and `app` crates depend on the `system` crate.

## Checks

They are subcommands of `xtask`, and CI runs them on every change.

**`cargo xtask layers`** reads the description of the workspace from `cargo metadata`, and the lints and attributes from the files, and applies the rules above. `cargo xtask layers --list <layer>` prints the crates of a layer. CI uses it to build every `pure` crate for `x86_64-unknown-none`, a target without a standard library, and to type-check them for Windows and macOS.

**`cargo xtask doc-style`** checks the convention of [ADR 0008](adr/0008-documentation-tags-inside-rustdoc.md): the header of every Rust, C, shell, Python and Docker file and of every workflow, and the tags in the documentation of Rust items. It does not check the comments of C functions.

**`cargo xtask binaries`** fails if a file of the repository starts with the magic number of ELF: programs, libraries and object files are built and not committed.

**`cargo xtask proto-header`** writes the C header of the runtime from the definitions in `splicefuzz-proto`. With `--check` it fails if the file is out of date.

**`cargo xtask runtime`** compiles each file of the runtime with `-Wall -Wextra -Wconversion -Werror`, with and without optimizations, and runs the analyzer of clang and clang-tidy on it, with the rules in [`.clang-tidy`](../.clang-tidy). It needs the development image.

**`cargo xtask coverage-plot`** is not a check. It draws the positions that a campaign saw, from its log, as the picture in [`roadblocks.md`](roadblocks.md).

**`cargo xtask unsafe-ledger`** writes [`docs/unsafe.md`](unsafe.md), the list of all `unsafe` code of the `system` crate with the reason why each piece is correct. With `--check` it fails if the file is out of date. In both modes it fails if a piece has no reason:

- An unsafe block, `impl`, `extern` block or attribute needs a `// SAFETY:` comment directly above it, or above the statement it is in. One comment justifies one piece.
- An `unsafe fn` needs a `# Safety` section or `@pre` tags in its documentation. An `unsafe trait` can have either form.
- A reason has at least 20 characters. That refuses "ok" and "see above", and nothing more: whether the reason is true is decided in review.
- `unsafe` inside a macro is refused, because the parser cannot see what it belongs to.
