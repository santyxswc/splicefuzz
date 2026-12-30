# Architecture

This document describes the code that exists and the rules it is checked against. What is planned is marked as planned.

## What exists

| Crate | Layer | Contents |
| --- | --- | --- |
| [`splicefuzz-core`](../crates/splicefuzz-core) | `pure` | `Verdict`, `Signal` and `Resource`: what one execution of the target ended as. `Escaped`: bytes that the target controls, made safe to print. `coverage`: what an execution reached, and whether it is new, described [below](#how-coverage-is-judged). `comparison`: two operands that a target compared, and where. `dictionary`: the parser of dictionaries in the format of AFL. `rng`: the random generator, with a stream for each consumer. `mutation`: changes to an input as data, and `apply`, which performs them. `lineage`: where an input comes from, and the text record that says it |
| [`splicefuzz-engine`](../crates/splicefuzz-engine) | `pure` | `Executor`: the port through which a target is run. `repro`: runs it once and reads its report. `triage`: runs the findings of a campaign and puts them in groups. `tmin`: makes an input smaller while an `Oracle` says that it does the same. `campaign`: the loop of the fuzzer, which decides what is a finding, which ones are saved and which inputs are kept. It uses coverage if the executor reports it. `Memento`: a campaign as bytes, [to go on from there](#how-a-campaign-goes-on). `cmin`: runs every input of a corpus and [chooses a few](#how-a-corpus-is-reduced). `showmap`: runs the target once and says which positions it reached and where they are, through the port `Symbolizer`. `comparisons`: does the same with [what the target compared](#how-a-target-reports-its-comparisons). The ports it needs are described [below](#how-a-campaign-runs) |
| [`splicefuzz-mutators`](../crates/splicefuzz-mutators) | `pure` | `Havoc`: a mutator that performs a random number of random operations, with the words of a dictionary if it has one. `splice`: the start of one input and the end of another. `walk`: every small change of an input, in order. `InputToState`: [what the target compares its input with](#input-to-state), written over it. `stages`: the four as [the stages of a campaign](#what-a-turn-does), by its configuration |
| [`splicefuzz-triage`](../crates/splicefuzz-triage) | `pure` | `parse_asan` and `parse_ubsan`: the parsers of the reports of AddressSanitizer and UndefinedBehaviorSanitizer, which are text that the target writes. `diagnose`: [what happened](#what-is-said-about-a-crash), from the verdict and that text. `SignaturePolicy`: which crashes are the same bug. `assess`: how bad a kind of error usually is, and its CWE. `TriageReport` and `markdown`: the findings in groups, and their page. `parse_symbols`: the parser of the answers of `llvm-symbolizer`, whose names come from the target |
| [`splicefuzz-proto`](../crates/splicefuzz-proto) | `pure` | What the fuzzer and the runtime inside the target share: the layouts, `decode_greeting` and `AddressTable`, which read what the target wrote, `decode_log`, which reads [its comparisons](#how-a-target-reports-its-comparisons), the messages of the channel with the order in which they may come (`Dialogue`), and the C source of the runtime. It is specified in [`protocol.md`](protocol.md) |
| [`splicefuzz-os`](../crates/splicefuzz-os) | `system` | Sealed memory files, `SharedRegion`, the memory that a target writes, `InputRegion`, the memory from which it reads its input, `Channel`, the pipes to a target that stays alive, starting and ending processes, reading files that can be traps, open directories in which files appear whole or not at all, the signals that ask for a stop, random numbers of the system, and facts about the host. `sandbox`, `auxiliary` and `reserved`: [the confinement](#the-sandbox) of the target and of the fuzzer |
| [`splicefuzz-exec`](../crates/splicefuzz-exec) | `adapter` | Three executors: `ForkExec` starts a new process for each input, `Forkserver` has a child of a target that stays alive for each one, and `Persistent` runs many in one child. `Retrying` and `Confirming` go around the last two in a [campaign](#the-executors-of-a-campaign). `Session`: the [target that stays alive](#a-target-that-stays-alive). `LlvmSymbolizer`: the `Symbolizer` of the engine, as another process. The options of the sanitizers |
| [`splicefuzz-store`](../crates/splicefuzz-store) | `adapter` | `load_seeds`: reads a directory of seeds with traps in it, and `load_dictionary` a dictionary. `CorpusDirectory`: writes a directory that has only inputs. `ReportDirectory`: writes the one of a triage. `Queue` and `Campaign`: the `Corpus` and the `FindingSink` of the engine. `Existing`: a campaign that goes on, and what is taken back from its directory. `OutputDirectory`: reads the [output directory](output-directory.md), lists its findings, and rebuilds a saved input from its seed |
| [`splicefuzz-monitor`](../crates/splicefuzz-monitor) | `adapter` | `JsonLines`: an `EventSink` that writes the [log](output-directory.md#the-log) of a campaign. `json`: the parts that all JSON outputs have in common. `triage` and `sarif`: a `TriageReport` as JSON and as SARIF 2.1.0 |
| [`splicefuzz`](../crates/splicefuzz) | `app` | The facade: `cc`, `fuzz`, `showmap`, `cmin`, `lineage`, `repro`, `triage`, `tmin` and `doctor`, one function for each use case, and their serialized form |
| [`splicefuzz-cli`](../crates/splicefuzz-cli) | `app` | The program `splicefuzz`: arguments, text output and exit codes. It is described in [`cli.md`](cli.md) |
| [`splicefuzz-contract`](../testing/contract) | `tool` | The tests that every executor has to pass, described [below](#what-every-executor-guarantees), with the table of the target that they use; and `ports`, the tests that every `Corpus` and every `FindingSink` has to pass |
| [`splicefuzz-e2e`](../testing/e2e) | `tool` | Tests that run the C programs of [`testing/programs`](../testing/programs) through the executor and the facade, and two that kill a process while it creates a campaign or stores findings and entries. `escaping-engine`: a fuzzer that attacks its machine, for the tests of [its confinement](#the-engine-and-the-auxiliary-process) |
| [`splicefuzz-synthetic`](../testing/synthetic) | `tool` | `SyntheticTarget`, an executor that is a table and not a process, and the other ports of a campaign in memory. The table can have coverage: a word that is compared byte by byte, loops, and positions that change between runs. Its own tests are those of `campaign` |
| [`splicefuzz-chaos`](../testing/chaos) | `tool` | What the chaos suite needs: a campaign that is started, killed at a moment that a seed chooses, and resumed; the processes that are left; and two output directories compared file by file. The tests are in [`crates/splicefuzz-cli/tests/chaos`](../crates/splicefuzz-cli/tests/chaos) |
| [`xtask`](../xtask) | `tool` | The checks described below |

The tests of the program itself are in [`crates/splicefuzz-cli/tests`](../crates/splicefuzz-cli/tests) and not in `testing/e2e`: cargo tells only the tests of the same package where a binary is. They take the compiled programs from `splicefuzz-e2e`. They are also apart because they start processes with the standard library, which the sweep of an executor in the same process would kill. The tests of the executor with the memory that a target shares are in `testing/e2e` too. Those of the runtime alone, and those of `Session`, are in [`crates/splicefuzz/tests`](../crates/splicefuzz/tests), because they start targets with the `system` crate, which a `tool` crate may not use.

The tests of `campaign` are in [`testing/synthetic`](../testing/synthetic) and not in the engine. They need a mutator, which depends on the engine, and ports that use the standard library, and a pure crate may not have either, in its tests too. `cargo test -p splicefuzz-engine` therefore does not run them.

The program has ten commands, and each one is a function of the facade, which `cc` and `c++` share. They compile a target [with the instrumentation](#how-a-target-reports-its-coverage). `fuzz` runs a [campaign](#how-a-campaign-runs) and leaves an [output directory](#how-a-campaign-is-stored). `lineage` rebuilds one input of that directory. `repro` runs a target once. `triage` does it for [every finding of a campaign](#how-findings-are-put-in-groups), and `tmin` [makes one smaller](#how-an-input-is-made-smaller). `showmap` runs it once too, and lists [the edges that it reached](#how-an-edge-gets-a-name) or [what it compared](#how-a-target-reports-its-comparisons). `cmin` [reduces a corpus](#how-a-corpus-is-reduced). `doctor` looks at the host. `fuzz` is guided by the coverage of the target, unless it is told to be blind. [`roadblocks.md`](roadblocks.md) has measurements of what that buys.

### How findings are put in groups

`Triage`, in the engine, is given one input at a time. It runs it, makes the diagnosis and adds it to the report, and says if that made a new group. It never sees a file. The facade does the rest:

1. It checks everything that can be refused: the options, the output directory of the campaign, the target. Then it creates the report directory.
2. `OutputDirectory::findings` lists a directory, with a limit for its entries, and says why each one that is not an input is left out. It looks at the size of a file without opening it. The smallest input comes first.
3. Each input is read, run and forgotten. If it made a new group, its package is written at once, with the standard error of that run. So the memory is for one input and for the names, and the example of a group is the smallest input that made it.
4. The three forms are written last.

### How an input is made smaller

`tmin`, in the engine, does not know what has to stay the same. That is an `Oracle`: `learn` takes what the first run did, `check` compares the next ones with it, and `holds` judges each smaller input. `SameSignature` is one, and `SameEdges` another. The order in which blocks are tried is the one of `--trim` in a campaign, down to one byte, and both use the same code. After the blocks come the values: `0` is written over what is left. The rounds end when one changes nothing, or with the budget.

## How a target is run

`ForkExec` runs the target once for each input:

1. The input is copied to a memory file, which is then sealed. The target reads it as its standard input or through a path, and cannot change it.
2. A second memory file, of fixed size, receives the standard error. What does not fit fails to be written, and nobody has to read while the target runs. The standard output is discarded.
3. The new process gets its own process group. Before it executes the program, it asks the kernel to kill it when the fuzzer ends, gives up the right to gain privileges, limits its core dumps, the size of its files and its address space if it was asked to, and marks every descriptor it was not given to be closed. Its environment has only what the caller passed and the options of the sanitizers.
4. The process executes the program itself, without `execvp`. That function gives a file that is not a program to a shell, whose exit code would look like a verdict.
5. The fuzzer waits with a deadline. At the end, whatever it was, the process group is killed while the target is still a zombie, so that its number cannot belong to another process.
6. Descendants that left the group are adopted by the fuzzer, or by [the process that starts the target for it](#the-engine-and-the-auxiliary-process), which kills every child that it did not start itself. A process that uses `ForkExec` must therefore not start others by any other means.

**The limits.** `ResourceLimits` says how much a target may use, and every executor sets the same ones: `RLIMIT_FSIZE` for a file, and for memory `RLIMIT_AS` or an option of the sanitizer. Both numbers of a limit are the same, so the target cannot raise it, and a limit that cannot be set is an error of the start. `Runtimes::find` decides which of the two it is for memory: it reads the file of the program in pieces, up to its size at the start, and looks for the names that the runtimes of the sanitizers leave, as AFL++ does. The memory that is shared with the target is written through a mapping, which the limit of a file does not count. The standard error is a file, and the limit has to be larger than it: if not, one byte too many on it would be a signal and not a failed write.

With coverage, the target also gets a descriptor of the memory in which it counts, and there is more to do. Before the first run, a greeting asks how many edges the target has. Before the step 3, the header of that memory is cleared. After the step 6, when no process of the target is left, the counts are copied out and the memory is left with zeros. [Below](#how-the-executor-reads-the-map) are the details.

`fuzz` does this for every input with `--executor forkexec`, and for the inputs that have to be [confirmed](#the-executors-of-a-campaign) with the other executors. It is always without core dumps and without a symbolizer, and never reads the report: it only stores the start of it. `repro` does it once, and suppresses the core dump with `--no-core`. It then looks for the report of a sanitizer in the standard error, whatever the verdict is, and [compares the two](#what-is-said-about-a-crash). A target that completed and left a report is neither clean nor a finding. The process number in the report is compared with the one that was started.

A target that could not be started is an error and never a verdict. Nothing of this confines the target. That is what [the sandbox](#the-sandbox) does. Without its PID namespace two gaps remain: if the process that starts it is killed, the target dies and its descendants may not; and a target that creates processes fast enough can outrun the cleanup, which then says that it is not complete.

## The sandbox

```text
engine ── auxiliary process ── A, the launcher ── B, process 1 of the PID namespace ── C, the target or its forkserver
```

The first two are [the next section](#the-engine-and-the-auxiliary-process). Without Landlock they are one process, the fuzzer, and in this section "the fuzzer" is whichever of them does the work.

`splicefuzz-os` has it in `sandbox`. [ADR 0015](adr/0015-launcher-of-the-target.md) says why it is made this way. `Supervisor::within` changes how a target is started, and nothing else: an executor still has a child, its pipes and its status.

1. The fuzzer writes an **order** in a sealed memory file: the layers, what is hidden, shown and can be written, the ABI of Landlock, the program, its arguments, its environment, its limits. It starts the launcher, `/proc/self/exe` with a private first argument, as it starts any target, and gives it the order and one end of a socket.
2. **A** checks that it has one thread, reads the order and refuses it if one byte is wrong. It creates the namespaces, denies `setgroups` and writes the two maps, which give the user the same number inside.
3. It makes every mount private, so that nothing that follows reaches the host. It opens the program and what is to be shown. Then it mounts, from the root downwards: an empty read-only tmpfs over what is hidden, one tmpfs with a maximum size for the temporary directories, and read-only what is shown. Each place is opened without following a link, and mounted on through its descriptor, so a link that somebody plants in between moves nothing. No path comes from the target.
4. **B** is created. It mounts a new `/proc`, and creates **C**, which enters the working directory, drops every capability, takes the limits, builds the rules of [Landlock](adr/0016-landlock-for-the-target.md), applies them as its last step, and executes the program. If any step fails, the socket says which one and nothing is executed.
5. The socket says that the target runs, with its number inside. The fuzzer uses that number only to compare it with the one in a report.
6. When C ends, B kills and reaps what is left, says how C ended, and ends. A ends in the same way. If both do not say the same, the launcher was killed by somebody, and that is an error.

Without a PID namespace there is only A, and it becomes the target. Without mounts, step 3 does not happen, and the rules of Landlock are also about reading: everything next to what is hidden gets one. The fuzzer then creates a temporary directory for the target, and removes it in the first sweep that finds nobody left.

Once C exists, B denies itself with Landlock all but reading `/proc` and sending signals.

A, B and C ask the kernel to be killed with the one before, and check that it is still there. B cannot be killed or stopped from inside.

**Signals.** The fuzzer sends them to the launcher, through its descriptor or as the process group that it leads, and it has not been waited for, so the number cannot belong to another process. To look for processes that an input left in a session, it asks B through the socket. No number that came from the target gets a signal.

**A launcher is used for one execution of `ForkExec`**, and for a whole session of the other executors. A session ends with a timeout, with a violation and, in `fuzz`, after `--sandbox-restart` inputs. The processes of each input are ended before the next one in any case. What a new launcher also cleans are the temporary directories.

## The engine and the auxiliary process

The engine is the process that reads what a target writes. It gives up what it does not need before the first target runs, and another process starts the targets from then on. [ADR 0017](adr/0017-confined-engine-and-auxiliary-process.md) says why. `fuzz`, `repro`, `cmin`, `tmin` and `triage` do it if Landlock is one of the layers, in this order:

1. The command reads its inputs, and all that it wants to know of the system. It creates its output directory, or the file of `tmin`: `Reserved` in `splicefuzz-os` remembers that nothing is in it yet.
2. The executors describe every start that they can ask for: `ForkExec::plans` and `Launched::plans` give a `Plan` for each. That is all of a `Launch` except the descriptors. An environment names a descriptor by its position (`Word`), and the launcher gives the descriptors of a target fixed numbers from 3 on.
3. `Auxiliary::start` writes each plan as a sealed order of [the launcher](#the-sandbox), and executes `/proc/self/exe` with another private first argument. The new process checks what it was given, becomes the subreaper and says that it is ready.
4. `confine_engine` checks that this process has one thread, and applies the rules of Landlock.
5. The target is greeted for the first time. The report says what the engine could do.

**The messages** are of 16 bytes, over a socket that keeps their limits (`SOCK_SEQPACKET`). Each one has a kind, and what a kind does not use has to be zero. To decode one is to read its numbers, encode them again and compare, so there is one form for each message and no parser to fuzz.

| From the engine | With | Answer |
| --- | --- | --- |
| Start | The number of a plan, and its descriptors | Its number and the PID of its launcher, with a descriptor of that process. Or why it was not started |
| Kill | The number of a start | None. An unknown number is ignored |
| Sweep | Nothing | How many processes were ended, and whether none is left. It also removes the temporary directories |

When a launcher ends, the auxiliary process says how, without being asked. What the launcher says about the target still goes to the engine directly, over its own socket.

**`Supervisor` hides the difference.** Its `Sandbox` holds the auxiliary process, if there is one. `spawn`, `wait` and `reap_orphans` then ask it, and an executor does not see who started its child. Each wait of the engine for an answer has a limit of 60 seconds, except the one for a sweep.

**The end.** The auxiliary process waits for its children, the socket and the process of the engine at once. If the engine ends or sends something that is no request, it kills its launchers, looks for what they left, removes the temporary directories and an output that nobody used, and ends. If it ends first, every question of the engine is an error (`AuxiliaryLost`).

## What is said about a crash

Everything here is in `splicefuzz-triage` and executes nothing. It is a line of pure functions, and each one has a type of its own as its result:

1. **`diagnose` takes the verdict and the standard error.** A chain of links looks for the last report of each sanitizer, and the one that starts last in the text is kept. `Cause` then says what ended the run: a report, if the signal is the one with which a sanitizer ends a program; if not, the signal; or the deadline. The verdict always answers, so there is no crash without a cause.
2. **`SignaturePolicy::sign` takes the cause.** The kind of error and the first functions of the program make a `Signature`. The policy is a value, so that two of them can be compared on the same crashes ([ADR 0014](adr/0014-crash-signature.md)).
3. **`assess` takes the cause too**, and gives a class and the CWE from a table. The class is a heuristic and says so wherever it is shown.
4. **`TriageReport` puts the findings in groups**, with limits that are decided before the first one. `markdown` writes it for people. `splicefuzz-monitor` writes it as JSON and as SARIF, because the pure crates have no `serde`.

`repro` does the first step, `triage` all of them, and `tmin` the first two for each run. [`triage.md`](triage.md) has the rules, the table of classes, and what none of this tells.

The parsers share the code that reads stacks, signals and summaries, because the sanitizers share the code that writes them. A report of UndefinedBehaviorSanitizer has another first line, with the place in the source code and a sentence, and nothing else is different.

## A target that stays alive

`Session`, in `splicefuzz-exec`, is what two of the [executors](#the-executors-of-a-campaign) are built on.

The runtime of `splicefuzz cc` is also a forkserver ([ADR 0012](adr/0012-two-pipes-to-a-forkserver.md)). The target is started once, and it calls `fork` when it is told to. A program with its own `main` gets a child for each input. A harness of libFuzzer can also have a child that runs many. The messages, the order and the deadlines are in [`protocol.md`](protocol.md#the-channel). The parts are these:

- **The rules are pure.** `Dialogue` in `splicefuzz-proto` knows which report may come after which command. It has no input or output and no clock, so its tests try every order of messages up to twelve steps, and it is fuzzed.
- **The waits are in one place.** `Channel` in `splicefuzz-os` waits for a whole message, for the end of the process that was started or for the deadline, and never writes more than fits.
- **The states are types.** `Launched::start` starts the target, `greet` gives a `Greeted`, and `forking` or `persistent` gives a `Session` of that mode. An input before the hello, or a persistent child in the wrong mode, does not compile. Inside a session the state is a value, and a command out of its turn is an error that changes nothing.
- **An outcome is what the target says**, except for a timeout. A violation of the protocol is an error with its name, and never an outcome. After either, everything of the target is killed, and the session only gives what the last input left.
- **The cleaning is the one of `ForkExec`**, with a difference: the process group has the forkserver in it, so it is killed only at the end. What an input leaves is found among the children that this process adopted, after each child that ends and every 100 inputs of a persistent child.

**What it costs.** One processor of a Ryzen 7 5700G, with clang 23, on 2026-12-26. Other programs were running, and the load average of the last minute was between 4 and 6 on 16 threads. The counts are taken after each input, and the standard error is not read in the sessions (`taskset -c 3 target/release/examples/session`, of `splicefuzz-exec`; the best of five rounds):

| Target | New process | A child for each input | One child for all |
| --- | --- | --- | --- |
| A harness that does nothing | 599 µs | 226 µs | 9.3 µs |
| The same with AddressSanitizer | 3342 µs | 1195 µs | 9.9 µs |
| [`magic-bytes.c`](../targets/roadblocks/magic-bytes.c), with its own `main` and linked with `-static` | 444 µs | 168 µs | — |

Starting a session and ending it takes 0.65 ms, 3.1 ms with AddressSanitizer, and 0.51 ms for the static program. That is what it costs to start a dead target again. Looking for processes that were left takes 12 µs, which is more than an input of a persistent child, and that is why it is not done after each one. The file for the standard error has 1 MiB, and only its parts with data are read: the kernel says where they are. Reading all of it, as versions up to 0.3.0 did, takes longer than a child for an input does. [Below](#the-executors-of-a-campaign) is what that changed.

## The executors of a campaign

`splicefuzz fuzz --executor` has three values and `auto`, which takes the fastest that the target allows. All three are behind the port `Executor`, and give the same trace for the same input if the target is deterministic.

```text
ForkExec                                             a new process for each input
Confirming<Retrying<Forkserver>, ForkExec>           a child for each input
Confirming<Retrying<Persistent>, ForkExec>           a child for many inputs
Confirming<ForkExec, ForkExec>                       what forkexec is in a campaign
```

**One execution, in each mode:**

1. `ForkExec` does the [six steps](#how-a-target-is-run) above, with a process that the kernel started and whose end the kernel tells.
2. `Forkserver` starts the target with the first input, and again if it is dead. For each input it writes the input to the shared file, tells the forkserver to spawn, and waits for the report of the end or for the deadline. Then it ends what the child left, takes the counts and reads the standard error.
3. `Persistent` also needs a child. It writes the input to shared memory, says run, and waits for done, for the end of the child or for the deadline. Then it takes the counts and the standard error, both of which start empty with each input. After 1000 inputs (`--iterations`) the child is told to end, and the next input gets another one.

The counts are taken only when the protocol says that nobody writes them: after the child has ended, or between done and the next run. After a deadline or a violation the whole session is killed, and the next one has a new map, a new input and new pipes.

**A death is not always of the input that was running.** A persistent child remembers what earlier inputs did to it. So `Persistent` keeps its own copies of the last 8 inputs before the current one. Eight is a choice: enough to see what came before, and with inputs of the default maximum they are 8 MiB. If the child had already died when an input comes, that input is run in another child, and the death is told apart. If it dies when it is told to end, the last input gets the blame.

**`Retrying` starts a target again.** It does so before an input, up to 3 times in a row. If the third fails too, the campaign ends with a typed error. A start that works sets the count back, so a target that kills its forkserver with each input is started for each input, and never gives up. If the target ends or breaks the protocol while it has an input, that is no error and no verdict: the input is *suspicious*.

**`Confirming` asks a new process.** It has the fast executor and a clean `ForkExec`:

| The fast one says | The clean one says | What the engine gets |
| --- | --- | --- |
| completed | is not asked | completed |
| crashed | crashed, with any signal | the crash of the clean one |
| crashed | something else | what the clean one says, not reproduced |
| over a limit | anything | what the clean one says |
| timed out | ended | what the clean one says, slow |
| timed out | timed out | timed out |
| a child had died before this input | anything | what the clean one says, not reproduced |
| nothing: the input is suspicious | anything | what the clean one says |

A second signal is still a confirmation. The same bug can abort in one process and be a SIGSEGV in another, and the verdict that counts is the one that can be repeated. The trace and the report of a finding are always those of the clean run, so a report of AddressSanitizer is of a process that ran nothing else. The clean one has a deadline of its own, which is three times the other and at least 1 s, or `--hang-timeout`. If `ForkExec` is the fast one, its crashes are of a new process already, and only its timeouts are run again. The confirmation is part of the execution, and is not counted as another one.

**What a session says is not believed when it is bad news, and is when it is good.** A target that took over its forkserver can hide a crash by saying that the input completed. To find that out, every input would need a new process. The [threat model](threat-model.md) lists it.

**What this costs.** [`performance.md`](performance.md) compares the three with AFL++ and libFuzzer. These are other targets: executions per second of whole campaigns, with everything that a campaign does, on one processor of the same machine on 2026-12-27, with a load average between 4 and 6 on 16 threads:

| Target | `forkexec` | `forkserver` | `persistent` |
| --- | --- | --- | --- |
| `magic-bytes.c`, linked with `-static` | 1870 | 5100 | — |
| A harness that does nothing | 1560 | 4060 | 82,500 |
| The same with AddressSanitizer | 276 | 787 | 73,600 |

The first row is the median of seven campaigns that took turns, and the others the median of three. The budgets are 3000 executions for new processes (6000 in the first row, and 600 with AddressSanitizer), 15,000 for the forkserver and 200,000 for the persistent child. The only seed is `AAAAAAAA`. This is one of them, with the program and the seed that [`roadblocks.md`](roadblocks.md#magic-bytes-what-coverage-buys) compiles:

```sh
./dev.sh taskset -c 6 target/release/splicefuzz fuzz -i target/roadblock/seeds -o target/roadblock/speed \
    --seed 1 --max-len 48 --deterministic --quiet --budget 15000x --executor forkserver -- target/roadblock/magic-bytes
```

Part of this speed comes from how the standard error is read. When the whole file of 1 MiB was read after each input, as 0.3.0 did, the same version had 851 executions per second in place of 2067 with `forkexec` on `magic-bytes.c`, and 3097 in place of 87,757 with `persistent` on the harness that does nothing. That was another session, a day before.

*Confirmation* costs a new process for each crash, and `persistent` also needs another child after one. On [`planted-harness.c`](../testing/programs/planted-harness.c), where 1321 of 5000 inputs crash, the three executors reach 1506, 2095 and 3317 executions per second. So a persistent campaign that crashes at every fourth input is still faster than one with new processes, but by a factor of 2 and not of 50. If the harness kills its forkserver at every input, `persistent` has 515 executions per second and `forkexec` 1230: each one costs a new process and a target that is started again.

## How a target reports its coverage

`splicefuzz cc` compiles a target with the instrumentation of clang and links a runtime in C, of about 1100 lines with its comments ([ADR 0006](adr/0006-target-runtime-in-c.md)). With `--cmp` there is one more file, of about 600. The runtime is inside the crate `splicefuzz-proto`, so that it is part of the package that is published, and the wrapper compiles it for each program. The runtime counts the hits of each edge in memory that the fuzzer owns. [`protocol.md`](protocol.md) says what is in that memory and in which order things happen.

These are its parts:

- **The wrapper.** A function without effects turns the arguments of the user into a plan: what is added, whether the runtime is needed, and which options choose the machine. The rest of `cc` does what the plan says.
- **The runtime.** It uses no heap and no stdio, it has no lock that anybody waits for, and it remembers up to 256 modules. The function that clang calls at each edge has 8 instructions on x86-64 and no branch.
- **The memory.** `SharedRegion` owns a sealed memory file and its mapping. It never gives a reference to it: `copy` and `take` read it with volatile accesses into a buffer of the caller ([ADR 0009](adr/0009-target-is-hostile.md)). `take` also leaves zeros, 8 bytes at a time, and does not write words that are zero already.
- **The decoders.** They read a private copy and believe no number in it. They are fuzzed.

### How the executor reads the map

`ForkExec` has a setting for the coverage: none, or the guards of the target up to a maximum. The other executors get the number of guards from it.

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

Processes per second of a small target on one core, one process for each input (`./dev.sh taskset -c 0 cargo run --release --package splicefuzz --example executions`): 1608 plain, 1542 instrumented without a map, and 1525 instrumented with a map that is taken each time. A whole campaign with new processes has about 8 % fewer executions per second with coverage than without it, on the target of the [roadblocks](roadblocks.md#what-these-numbers-do-not-say).

## How a target reports its comparisons

A target that was built with `splicefuzz cc --cmp` can say what it compares. [ADR 0013](adr/0013-comparison-log.md) has the decisions, and [the protocol](protocol.md#the-comparison-log) the layout and what is left out. `showmap --cmp` asks for one input. [A campaign](#input-to-state) with `--cmp` or `--auto-dictionary` asks once for each entry of its queue. Without them it does not create the memory.

1. **The callbacks.** Clang calls the runtime before each comparison of integers and each `switch`. The linker sends the calls of `memcmp` and five others through a function of the runtime, which calls the original. If nobody asked, each of them is a load and a branch more.
2. **The log** is a third `SharedRegion`, with a header, 4096 records of a fixed size and the counts of what was dropped. The target gets it only if it said that it can write one.
3. **`LogRegion`**, in `splicefuzz-exec`, is the same for the three executors. `prepare` clears the region and writes whether this input is recorded, before the process starts or the message is sent. `collect` makes one copy when the process has ended or the child waits, and gives it to `decode_log`. If a process of the target may be alive, the next execution gets another region.
4. **`decode_log`** believes no number of the copy. A wrong header is a `LogError` and nothing is used. A wrong record is left out and counted. It gives a list of `Comparison`, which has at most 4096.
5. **The port.** `Executor::log_comparisons` says whether the next executions are recorded, and `Executor::comparisons` gives a `ComparisonLog` for the last one: not asked, not supported, refused, or read. A refused log is no error of the execution: its verdict and its trace are still there. An executor that knows nothing about comparisons needs neither function.
6. `Retrying` and `Confirming` pass both on. If an input was run again in a new process, the comparisons are those of the run that gave the verdict.

## What every executor guarantees

The trait `Executor` says which functions there are. These eleven points say what they mean, so that one executor can replace another:

1. **Verdicts.** An exit code, a signal and a deadline each give their own verdict. A target that ends itself with SIGKILL crashed, and one that the executor killed at the deadline timed out. If the executor limits the size of a file, a target that the kernel ended for it reached the limit, and did not crash. A target that could not be started is an error.
2. **The input is the input.** The target receives exactly the bytes it was given, also when there are none.
3. **Independence.** The verdict does not depend on the executions before it. `Persistent` promises this only for a target that keeps nothing between inputs. What it does promise is that a verdict, a trace or a report never belongs to the input before because of the executor.
4. **Deadline.** A target that does not end is stopped no earlier than the deadline and no later than two seconds after it, even if it ignores SIGTERM. Most of the two seconds is for a loaded machine. The time that the executor gives agrees with this.
5. **Diagnostics.** They are what the last execution wrote to its standard error, up to a limit, and nothing from earlier ones. Zeros at the end may be missing: the length comes from the contents, and they cannot be told from what was never written.
6. **The input cannot be changed.** Whatever the target does to its input, the bytes of the caller and the next input are intact.
7. **Nothing is left behind.** When the executor returns, no process of the target is alive, also if it changed its session, except for those that the executor needs to go on: the forkserver, and the child that takes the next input. What a persistent child leaves is ended with the child, or every 100 inputs. A target that creates processes faster than they are killed is a known gap, and is not tested as solved.
8. **The trace has the length of the map.** After each execution the trace has exactly as many positions as `map_len` says, also after a crash or a timeout. An executor without coverage says zero and leaves the trace empty.
9. **The trace is of this execution.** It has no count of an earlier one, and nothing of what the buffer had.
10. **The same input has the same trace**, if the target is deterministic.
11. **The comparisons are of this execution**, and there are some only if they were asked for. The same input has the same ones, if the target is deterministic, with one thread and one process. An executor or a target without them says so.

The tests are in [`testing/contract`](../testing/contract), as a function that takes any executor. The target is [`contract.c`](../testing/programs/contract.c), whose first input bytes say what it does, and the same table is there as data, with the expected results. The three executors run the cases in [`testing/e2e`](../testing/e2e/tests/contract/main.rs), and so do `Forkserver` and `Persistent` inside the decorators of a campaign. `ForkExec` and `Forkserver` do it with the input as standard input and as a path. The same source is also a harness, which is what `Persistent` runs. Without coverage `ForkExec` skips three cases, about the counts. With coverage nobody skips any. Some sequences are there for executors that keep the target alive: 120 inputs of all kinds in a row, where a verdict of the input before would show, and a hang followed by another input, where the map has to be whole again. The synthetic target follows the table, with coverage, and skips the cases that only mean something for a process. The report names each skipped case with the reason, and a test fixes the list. Other tests run the cases on executors that are wrong on purpose, and check that the right ones fail.

## How an input is repeated

These parts exist so that a campaign can be run again with the same result, and so that an input can be rebuilt without running the campaign. What that promises to a user, how to check it and where it ends are in [`reproducibility.md`](reproducibility.md).

**Random numbers.** The generator is xoshiro256++, seeded through SplitMix64 ([ADR 0002](adr/0002-own-engine-instead-of-libafl.md)). A campaign has one seed and `Streams` gives each consumer its own generator, 2^128 steps after the previous one, so one more draw in one place does not change what the others get. A generator cannot be cloned: using the same stream for two consumers does not compile. The values of a seed do not change between releases, and a table in the tests holds them.

**Mutations.** A `MutationOp` has all its parameters, so performing it needs no random numbers. A mutator draws an operation, performs it with `apply` and records it. Rebuilding an input calls the same `apply` with the recorded list. It is strict: an operation that does not fit the input, or would make it longer than the maximum, is an error and changes nothing.

**Lineage.** `encode` writes where an input comes from as text: a seed, or the number of its parent and one operation on each line. An operation that brings its own bytes has them in the record, in hexadecimal, so a parent and the operations are always enough. Each lineage has one text, and `decode` refuses any other. A record can come from somebody else's directory, so the decoder has limits and is fuzzed. The grammar is in the documentation of the module [`lineage`](../crates/splicefuzz-core/src/lineage.rs).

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
| `Executor` | How many positions its map has, and to run the target on an input and fill the trace with what it reached. It also says whether there is a [doubt](#what-is-believed) about the verdict, and takes another deadline |
| `Corpus` | How many entries there are, the bytes of one, and to add one |
| `Feedback` | How new what an execution reached is. It is not asked if the executor reports no coverage |
| `Scheduler` | Which entry has the next turn, and how many inputs are made in it: its *energy*. It is told about each entry that can be mutated, and what each input reached |
| `Stage` | To make the inputs of a turn, one after another |
| `FindingSink` | To save a finding with its lineage. `CheckpointSink`, for a campaign that can go on, also stores a checkpoint |
| `EventSink` | Nothing: it is told what happens |
| `Clock` | How long the campaign has been running |
| `StopSignal` | Whether somebody wants it to end |

The engine defines one more port, `Symbolizer`, that only [`showmap`](#how-an-edge-gets-a-name) uses.

1. Every seed is run once, in order. One that crashes or times out is a finding and is not mutated. Its lineage names its own entry as the parent, with no operations, so it can be compared with it like any other finding. If none is left, the campaign ends with an error.
2. Until the budget is spent or a stop is requested, the scheduler gives an entry a turn, and the stages make inputs from it, on each of which the target runs. A crash or a timeout is a finding. An input with which the target completes becomes an entry if it reached something new, and can be chosen from then on. Without coverage nothing says so, and it is forgotten.
3. The campaign returns a summary, which is also the last event.

### Which entry has a turn

`--schedule` chooses between three schedulers. `uniform` draws any entry with the same probability and makes one input from it. It is what 0.4.0 did: with it and `--block-sizes even`, and without trimming, a campaign saves the same inputs as one of 0.4.0, and a test holds that. `explore`, the default, and `fast` are one scheduler, `Cycles`, with two ways to compute the energy.

**The favored entries.** For each position of the map there is one best entry: the cheapest one that reaches it, and the oldest one of those with the same cost. An entry that is the best one for something is *favored*. The idea is of `afl-fuzz` (M. Zalewski, [Technical "whitepaper" for afl-fuzz](https://github.com/google/AFL/blob/master/docs/technical_details.txt), section 4), where a second pass chooses a smaller set among the best ones. That pass is left out here. The set is updated when an entry is added, by one walk over its trace. So adding takes a time that depends on the map and not on the queue. This is what it took on the machine of [the other numbers](#what-a-campaign-costs), with 1 position of 20 reached:

| Map | Each of the first 100 entries | Each of the last 100 of 5000 | To count a path, for each execution with `fast` |
| --- | --- | --- | --- |
| 4 KiB | 4.6 µs | 3.9 µs | 4.5 µs |
| 64 KiB | 69 µs | 61 µs | 22 µs |
| 1 MiB | 1.7 ms | 1.9 ms | 0.4 ms |

An entry is added once in its life, and choosing one takes less than 0.1 µs. `cargo nextest run --cargo-profile release --package splicefuzz-synthetic --run-ignored only --success-output final` prints the table again.

**What an entry costs** is its length times the effort of running it. The effort is the time of its quickest run, or, with `--deterministic`, its *work*: the sum of the smallest count of the bucket of each position that it reaches. The exact counts are not used, because they are gone when the trace is judged. Unstable positions are left out.

**A cycle** gives a turn to each favored entry, in the order of the queue, and then goes through the others. Each of those gets a turn with a probability of 1 in 4 if it never had one, and of 1 in 20 if it had. Both numbers are the ones of `afl-fuzz`. One that was passed over 40 times in a row gets its turn in any case, so no entry waits for more than 41 cycles. With `--no-favored`, each entry has one turn in each cycle.

**The energy** of `explore` is 128 inputs for an entry like the average of the queue. It is more for one that is quick, reaches many positions, is many entries away from a seed or had no turn yet, and less for one that is slow or reaches few. The table is in the documentation of [`Cycles`](../crates/splicefuzz-engine/src/scheduler/cycles.rs). `fast` is the schedule FAST of AFLFast (M. Böhme, V.-T. Pham and A. Roychoudhury, *Coverage-based Greybox Fuzzing as Markov Chain*, CCS 2016): the same number, doubled for each turn that the entry had, and divided by how many inputs took its path. The energy is always between 16 and 4096. AFLFast also chooses the entry with the fewest turns first, and the numbers only make sense together with that: an entry that is found in a late cycle has a small exponent. Here the order is the one of the cycle, and with `fast` an entry that is behind gets several turns at once, until it had as many as there were cycles or one of them had 4096 inputs. Without this, `fast` needed [about four times the executions](roadblocks.md#what-the-schedules-do) on a small target. The second rule of AFLFast, the rarest path first among those with as many turns, is not implemented.

A *path* is a hash of 64 bits of the classified trace, without the unstable positions. The table of the counts has 2^18 places and never fills up: two paths with the same place are counted together, and look more common than they are. It takes 1 MiB, and only `fast` has it.

No measurement chose these factors. The [ablation](ablation.md) compares the schedules, the favored entries, the trimming and the rest on seven targets, and [`roadblocks.md`](roadblocks.md#what-the-schedules-do) has thousands of campaigns on one small one.

### What a turn does

A `Stage` is told which entry has the turn, and then gives inputs until it has none left. Each one is the parent and the operations that were done to it, which is what the lineage needs. A pair of stages is a stage, so another kind of stage is one more element of the pair and no change in the loop. A stage can ask for the bytes of another entry, and it knows whether this is the first turn of the entry. It also knows whether the queue is *stale*: whether the cycle before this one ended without a new entry.

`splicefuzz fuzz` uses four, in this order, which `stages` of `splicefuzz-mutators` puts together:

1. **`InputToState`**, with `--cmp` or `--auto-dictionary`, and if the target can say what it compares. In the first turn of an entry it writes in it what the target compared it with. [Below](#input-to-state) is how.
2. **`Walking`**, with `--walk`. In the first turn of an entry it goes through the walks: flips, sums, boundary values and words, each change once. AFL has these as its deterministic stages. The whole of it takes about 440 inputs for each byte, without the words. So there are two limits: an entry of more than 1024 bytes is not walked, and an entry gets at most 65536 inputs. A walk that does not fit in what is left is not begun, because half of one would only try the start of the entry. If one was left out, the ones after it do not leave out what it would have made. Both numbers were chosen without a measurement.
3. **`Random`** with `Havoc`, which makes as many inputs as the energy says. With words, the ones of the user or the ones that [the target gave](#the-words-of-the-target), two more operations take part: a word over the input, and a word into it. Without them the choices are the same, bit by bit, as if there were no such thing.
4. **`Splicing`**, unless there is `--no-splice`. If the queue is stale, it makes as many inputs again as the energy says. For each one it draws another entry, joins the start of the one that has the turn with the end of that one, and changes the result with `Havoc`. The cut is between the first and the last byte in which they differ. If 8 entries in a row cannot be joined with it, the stage ends. The rule that this comes after a cycle that found nothing is the one of `afl-fuzz`. `uniform` has no cycles, so it never joins.

**An input that was joined has one parent.** The other entry gives bytes and not a lineage: the operations are a deletion and an insertion that carries them. So rebuilding is the same as for any other input.

**The blocks** that `Havoc` inserts, removes or overwrites are short most of the time. A draw first chooses the longest that the block can be: 31 bytes in 12 of 16, 127 in 3, and `max_block`, which is 4096, in 1. Then the number of bits of its length is uniform, as in 0.4.0. `--block-sizes even` leaves the first draw out. AFL also has tiers and prefers short blocks. The numbers here are of this project. What they change was measured on the harnesses of [`performance.md`](performance.md), in persistent mode, with five campaigns of 8 seconds of each kind in turns on one processor:

| | `parse`, executions per second | Mean length on `parse` | `return`, executions per second |
| --- | --- | --- | --- |
| `--block-sizes even --no-splice` | 51 600 (9 700 to 58 900) | 690 to 710 bytes | 71 600 |
| `--no-splice` | 63 200 (50 000 to 68 100) | 69 to 77 bytes | 70 600 |
| `--block-sizes even` | 54 800 (47 600 to 58 100) | | 69 400 |
| The default | 60 700 (58 400 to 68 100) | 81 to 93 bytes | 71 600 |

The speeds are medians, and what is in brackets is the slowest and the quickest campaign. The load average was between 8 and 19, on 16 threads. The lengths are the means of a million inputs, with two or three seeds. So short blocks are the default: the inputs of `parse` are about eight times shorter, and it runs about a fifth more of them. `return` does not read its input, and does not gain. On the [roadblocks](roadblocks.md#what-the-switches-do) they are neither better nor worse in executions. One campaign of the first kind, and one of the third in another session, were 5 and 45 times slower than the others. It was not found out why, and 39 more campaigns did not repeat it.

Calibration and trimming are not behind this port. They run when an entry enters, and each of their steps depends on the trace of the one before.

### Input to state

Many programs compare a piece of the input, as it is, with something that the input should have had there. If both operands are known, and one of them is found in the input, writing the other one in its place makes the comparison come out the other way. That needs one execution where random changes would need 2⁶⁴ for a word of eight bytes. The idea, and its name, *input-to-state correspondence*, are of REDQUEEN (C. Aschermann, S. Schumilo, T. Blazytko, R. Gawlik and T. Holz, *REDQUEEN: Fuzzing with Input-to-State Correspondence*, NDSS 2019). The stage was written from the paper.

1. **The execution with the log.** In the first turn of an entry, the campaign runs it once more with [the log](#how-a-target-reports-its-comparisons) on. This execution has a number and counts for the budget, like any other, and no other execution of a campaign records anything. If its log is refused, nothing is used and the turn goes on.
2. **What is looked for.** Each comparison gives both directions: the first operand is looked for and the second one written, and the other way round. A number is looked for with the size that it had in the comparison, in both byte orders. A block of memory is looked for as it is. So is a string, and it gives two inputs, because the new one has to end as well: after one comes the byte that ended the old string, and after the other a zero.
3. **The inputs.** Each place gives one input, with one `overwrite-bytes` that carries what is written. So the lineage of such an input is as short as it can be, and no new operation was needed. The length never changes: what does not fit is left out.

**Everything is bounded before the first input of the stage is run**, because the log is the word of the target:

| Bound | Value |
| --- | --- |
| Length of an entry whose comparisons are asked for | 8192 bytes |
| Comparisons of a log that are used: the first ones with different operands | 1024 |
| Places for one value: the first two and the last two | 4 |
| Inputs for an entry | 128 |
| Those of them that come from a value that is everywhere | 16 |

**Values that are everywhere.** A loop that compares each byte with zero, or a length with a limit, gives hundreds of comparisons whose operands are found in many places by chance. So the values have three ranks. First come those with at least two bytes that are neither 0 nor 255. Then the numbers of more than one byte that have only one of those. Then the rest: single bytes, values that are all 0 or 255, and what the compiler says is a constant of the program, which is not what came from the input. The last rank has the limit of its own. In each rank, every value gets its first place before any gets its second one. [The ablation](ablation.md#inputs-from-values-that-are-everywhere) has what that limit does: with none of those inputs two of four libraries are worse, and with 128 one is better.

**What is not written.** A number of eight bytes in the range where Linux puts programs, libraries and stacks, if it is not a constant: it is an address, it is another one in each run, and a campaign that wrote it would not repeat.

**What is left out of the paper**, on purpose:

- *No transformations.* If the program changes the value before it compares it, the operand is not in the input. A number in decimal, a sum of two fields and a word in base64 are not found. A string that is compared without its case is found, because the log has it as the program gave it.
- *No colorization.* REDQUEEN first makes as much of the input random as it can, so that a value is found only where it matters. Here a value that is in the input by chance is tried too, and costs one of the bounded inputs.
- *No repair of checksums.* A checksum that the program compares with a number in the input [is written like any other value](roadblocks.md#what-comparisons-buy), once. A change that has to be made together with its checksum is not found.

### The words of the target

What the program compares with is a dictionary that nobody had to write. From the same logs, a campaign keeps the constants that the compiler knew, in both byte orders, and the blocks and the strings of the six functions that are not in the input. `Havoc` uses them like the words of `-x`, also when it changes what was spliced. The walks do not: their length is computed from the words, and an entry would be walked with other ones than the entry before.

More than half of the bytes of a word are neither 0 nor 255, and at least two are. The others are mostly limits and sizes, and random changes make small numbers anyway. A word that is known, from `-x` or from before, is not kept twice. The first 256 words stay and the later ones are not kept: what is kept depends on the order of the comparisons and on nothing else, so a campaign repeats. An operand that was cut by the log, at 32 bytes, is no word.

At the end the words are [in the output directory](output-directory.md#contents), in a form that `-x` takes. `--cmp` turns the inputs of the stage on and `--auto-dictionary` the words, each without the other. Both are off by default, for what [the ablation](ablation.md#comparisons) says each one is worth.

### Trimming

`--trim` turns it on. It is off because [the ablation](ablation.md#trimming) found the start of a campaign better without it, on the libraries that were tried. A new entry is then made shorter once, after its calibration. Blocks are removed from it, from half of its length down to 4 bytes, and each removal stays if the target still reaches **exactly the same**: every position has the same bucket as in the first run. The two traces are compared position by position, and no hash takes part. Unstable positions are left out of the comparison, so an entry that has some is trimmed too: they decide nothing anywhere else either. At most 512 executions are spent on an entry. They count for the budget, and the log and the summary say how many there were and what they removed.

**Nothing that was saved is written again.** An input that reached something new is saved after it was trimmed, with the removals as the last operations of its lineage. A seed is saved already, so its shorter form is a new entry that comes from it, and is mutated in its place. The seed stays in `queue/` and has no turn.

So a new entry reaches the disk some executions after it was found: at most 4 of calibration, and 512 of trimming if there is any. If the fuzzer is killed with SIGKILL in between, that input is lost. An error or a request to stop does not lose it: what there is then is saved.

An attempt that crashes or hangs is a finding, like any other execution. One that reaches its deadline ends the trimming of that entry. An attempt that reaches something new is not kept, and its trace is not merged, so the same is still new when a mutation reaches it.

### What is believed

An executor gives a verdict and its `Standing`, which is what there is to say about it. The engine knows nothing about processes that stay alive or about new ones:

- `Firm`: nothing contradicts it.
- `NotReproduced`, with a signal: a process died with this input, or after the ones before it, and a new process did not. That is a finding of a kind of its own, saved with the inputs that the process had run before. The verdict and the trace are the ones of the new process, and they are looked at as usual: an input that completed there can become an entry. A not reproduced crash is not asked for its coverage, because it has none.
- `Slow`: it was running at the deadline, and ended within a longer one. It is counted. It is no finding, and it does not enter the queue, where it would make every execution of its children slow.

A `Verdict` is still only what a process did. `LimitReached` needs two things: the process died of the signal of a limit, and this executor had set that limit. Without the second one it is a crash. The campaign counts it in `Summary::limited`, and keeps nothing: the target did not fail, and what is made from that input would use as much. The first execution that was running at its deadline is where the campaign stops being sure to repeat, also if it was only slow.

**The deadline can come from the seeds.** With `Deadline::Calibrated`, the engine takes the longest run of the seeds and their calibration that completed in time, multiplies it by 10, rounds it up to 10 ms, and keeps it between 100 ms and 1 s. It gives it to the executor once, before the first mutation, and says it in an event. The factor is large because a deadline that is too long only costs time at each hang, and one that is too short costs a second execution at each slow input, and the repeatability of the campaign. The ceiling is the deadline that the seeds had. It is a decision by the clock, so a campaign with `--deterministic` has a fixed one.

### Errors, calibration and what is saved

An error of a port ends the campaign and is never a finding. A trace of another length than the executor had announced is such an error.

**An entry is calibrated when it enters**, if there is coverage: the seeds at the start, and the others when they are found. It is run until it was run 5 times in all, and the positions that differ from the first run are unstable from then on. A position that is reached half of the times looks stable in 5 runs once in 16, and each further run would halve that for the same price. What is missed has another chance with the next entry. These runs are executions like the others: they count for the budget and for the progress, and a stop is honored between them.

A calibration run that crashes or times out is a finding of that entry, with no operations, and goes the same way as the others. It ends the calibration, because its trace ends where the target died. The entry stays and can be mutated: it completed at least once, and the event of the calibration says what happened.

**Stability** is the part of the positions that were reached and are not unstable, in thousandths and rounded down. A low one means that the target depends on something other than its input.

**With coverage, a finding also has to be new**: it is saved only if it reached something that no finding with the same ending had, and then the rule below applies. The others are counted.

**Which findings are saved.** The same bug is found many times. Findings are put in buckets by how the execution ended: a timeout, a crash with a given signal, or a crash with a given signal that was not reproduced. A bucket takes each input once and 8 inputs by default, and the rest are counted and dropped. That counts too much, because different inputs can reach the same bug, and too little, because two bugs with the same signal share a bucket and the first can fill it. Grouping findings by cause is planned for the triage.

**What `splicefuzz fuzz` puts in the ports.** The function `fuzz` of the facade checks everything that can be refused before it creates the output directory. It chooses the [executor](#the-executors-of-a-campaign), for which the target is started once more. Then it calls `campaign` with it, the store, `CoverageFeedback`, the scheduler of `--schedule`, the stages, the log, a clock, and a stop signal that the program sets when it gets SIGINT or SIGTERM. The handler of the signal only stores a flag, which is read before each execution. It works once: the same signal again has its usual effect. The line of progress for people is a second `EventSink`, in the program. An error of the log is reported at the end, because watching a campaign is no reason to lose it.

**When the clock decides.** The budget and the pace of the progress events are each a number of executions, in which the runs of the seeds and of the calibration count, or a duration. The deadline can come from the seeds, and the cost of an entry can be the time that it takes. If neither is so, and both others are executions, no decision looks at the clock, and that is what `--deterministic` asks for. A timeout is the one verdict that depends on time. The first one is announced in an event, and the summary says from which execution on the campaign may not [repeat](reproducibility.md).

## How a campaign is stored

`splicefuzz-store` implements two ports. `Campaign` is the `FindingSink`. `Queue`, which it gives, is the `Corpus`: it has the entries in memory, because one is read in each turn, and it is a value of its own because a campaign uses both ports at once. An entry that is added is written with its lineage before the campaign goes on, like a finding. The two values share the directory and the entries, so an entry can be the parent of a finding as soon as it is added. A test runs a whole campaign over the disk twice, compares the two directories, and rebuilds every finding. Another does it with coverage, and rebuilds the whole queue. The tests in `splicefuzz_contract::ports` run on this implementation and on the one in memory. The layout, and what a reader can rely on, are in [`output-directory.md`](output-directory.md).

**A kill leaves no half-written file.** `Directory::create_file` writes to a temporary name, syncs, and renames without replacing. A test kills a process 100 times while it stores findings and adds entries, and checks every file that has its final name. It does not simulate a power failure.

**A new campaign is synced once.** To wait for the disk at each of thousands of seeds would take minutes. They are written with `Directory::create_file_unsynced`, which leaves out the syncs, and one `syncfs` makes all of them durable. Only then `splicefuzz/format` is created, and a directory without it is refused. One call covers every file and directory, so none can be forgotten; the price is that it also waits for what other programs wrote to the same file system. Another test kills the process 40 times while it creates a campaign with 1000 seeds, and checks that the campaign is complete or refused.

**A path is resolved once.** The output directory is opened once, and everything else is relative to that descriptor, one name at a time and without following links. A link that somebody plants during the campaign is refused.

**What is read back is hostile again.** `rebuild` follows the lineage of an input to its seed, which can be many entries away, performs the operations with `apply`, and compares each step with the stored file.

## How a campaign goes on

`resumable` is `campaign`, and writes down now and then where it is. `resume` goes on from there. The reasons for the design are in [ADR 0018](adr/0018-checkpoint-as-a-memento.md).

**The campaign can be cut in two between any two executions.** It asks in one place whether it has to end, before each execution, and there it is also written down. The place can be in the middle of the seeds, of a turn, of a calibration or of a trimming, and a memento says which. After a resume it goes on at that place. So nothing in the engine depends on whether it was cut.

### What a checkpoint has

Each port that remembers something implements `Resumable`: it writes its state, and takes it back. The five parts:

| Part | What it has | Why |
| --- | --- | --- |
| Head | The size and the hash of the target, and a hash of the parameters | It is the same campaign |
| | The budget, the executions and the time so far, how many times it was resumed | The budget is for all of it, and the summary too |
| | Positions of the map, seeds, entries, the counts of each kind of finding, bytes of the log | What the directory has to have, what is newer, and the limits and numbers of the next findings |
| Campaign | Both random streams | Every decision comes from them |
| | The entries that can be mutated, with their depth and turns, the cycle, and the turn that is running | What is chosen next |
| | The positions that ever changed between runs | They are not judged |
| | The place. For an input that enters: its bytes, its lineage, what its first run reached, what changed since then, and how far the trimming is | It goes on in the middle |
| | A hash of the queue, and one of the findings | The files are the ones that the rest is about |
| | The deadline, and the counters of the summary | The deadline came from runs that are over |
| Feedback | What completed runs, crashes and timeouts reached so far | What is new |
| Scheduler | For each entry its cost, its path and when it had its last turn; the best entry of each position; how often each path was taken | The energy and the order |
| Stages | What is left of the stage that runs, the words that were learned, and the replacements that are planned | The next input of the turn |

A map is written as runs of zeros and other bytes, and numbers with 7 bits in each byte.

What is not in it: the bytes of the queue, which are in the directory; what a harness keeps in its memory; and which inputs its process ran before.

### What happens on a resume

1. The lock is taken, and the parameters and the target are read and compared with the options.
2. The auxiliary process is started, with every start of the target that will be needed, and the engine confines itself. This is as in a new campaign, but nothing is created.
3. The checkpoint is read, then the entries and the findings that it speaks of. The target is asked for the length of its map. All of it is compared, and each port takes its state.
4. What is newer is removed, and the log gets its end back. Only from here on something in the directory changes.
5. The event `resumed` is written, a checkpoint is made, and the campaign goes on.

`Directory` in `splicefuzz-os` does the steps on the disk: a file is written and synced under another name, renamed, and its directory is synced. In a build with debug assertions, the variable `SPLICEFUZZ_TEST_DIE_AT_STEP` makes the program kill itself before the step with that number. The chaos suite uses it to cut between any two of them. A release does not have it.

## How a corpus is reduced

`splicefuzz cmin` keeps a few files that reach every pair of a position and a bucket that the whole corpus reaches. The choice is in `splicefuzz-engine`, is pure, and works with any `Executor`:

1. The files are run from the smallest to the largest, and those of the same size in the order of their names. The trace of each is compared with everything before it. A file that adds nothing is not needed, and its trace is forgotten. One that adds a pair is the smallest that reaches it, and is a candidate.
2. Of the candidates, the one that adds most is taken, until nothing is missing. What a candidate adds can only become less, so a heap finds the best one without counting all of them again.
3. A file that was taken early can be covered by the ones after it. Those are left out, the largest first.

The idea comes from `afl-cmin` of AFL, and the second step is the usual greedy choice for covering a set. The third one makes every kept file necessary, and that is why reducing the result changes nothing. A test compares the pairs of both directories, measured apart, for the queue of a real campaign (`testing/e2e/tests/suite/cmin.rs`), and another one does it for 300 random corpora.

It uses `ForkExec`, a new process for each file, twice. A persistent child would be much faster, and what it reports can depend on the inputs before. In a campaign the price of that is an entry too many. Here it is a file that is thrown away.

It was tried on 50 000 files of 113 bytes on average, which reach 65 pairs of the harness `parse`: 17 were kept, in 144 seconds for the 100 000 executions, with 20 MB of memory for `cmin`. That was on one processor, with a load average of 14 on 16 threads. A corpus of large files, or one that reaches many more pairs, was not tried. If `cmin` is killed while it writes, the files that have their name are whole, and nothing in the directory says that some are missing.

## What a campaign costs

These numbers are from one machine on one day: a Ryzen 7 5700G with Linux 7.3.9 and the frequency governor `powersave`, in the development container, which is limited to 4 processors. **Other programs were running on it**, and the load average of the last minute was between 2 and 7, on 16 threads. The speed was measured on 2026-12-27 with the code of 0.4.0. The rest is from 2026-12-25 and version 0.2.0, which had no coverage: what it did is what `--blind` does now. They say what a fuzzer that starts a process for each input takes there. How splicefuzz compares with others is in [`performance.md`](performance.md). What coverage adds is at the end.

**Speed.** This is with a new process for each input. The other executors are [above](#the-executors-of-a-campaign). `splicefuzz fuzz --blind`, from a release build and on one processor, on [`planted-overflow.c`](../testing/programs/planted-overflow.c) compiled with `clang -O1 -g`. Three campaigns of 10,000 executions each, with `--seed 7` and one seed, `hello`:

| Target | Executions per second (one machine, under other load) |
| --- | --- |
| Without a sanitizer | 1487, 1501 and 1480 |
| With `-fsanitize=address` | 259, 256 and 241 |

About three in ten of those executions crash, and a crash with AddressSanitizer writes a report. Another target gives other numbers.

**Executions until the planted bug.** With AddressSanitizer and the seeds 1 to 10, the first crash came at the execution 2 at the earliest and 13 at the latest, with a median of 2.5. The first execution is the one of the seed, so 2 is the first changed input. The number does not depend on the load. It is small because the bug is one operation away from the seed, and it says nothing about bugs that are not.

**Creating a campaign from 1000 seeds** of 31 bytes: 203, 211 and 203 ms, from the start of the program to its end, with one execution of `true` that took 2 ms (one machine, under other load, on ext4). Part of it is waiting for the disk, also for what other programs wrote.

**Size of the output directory.** After 5000 executions on 1000 seeds of 10 bytes, with 8 findings: 2028 files with 196 KB of contents, of which 111 KB are the log. They take 8.5 MB on the disk, because each small file takes a block of 4 KiB. With one seed and 10,000 executions there are 30 files, which take 168 KiB.

**What coverage adds.** These are from the same machine on 2026-12-26 and 2026-12-27, with clang 23, also with other programs running:

- *In each execution*, the counts are taken from the shared memory: 0.36 µs for a map of 4 KiB, 4.9 µs for one of 64 KiB and 87 µs for one of 1 MiB ([above](#what-it-costs)). Starting a process takes hundreds of microseconds. With new processes, on the target of the [roadblocks](roadblocks.md#what-these-numbers-do-not-say), a campaign has about 8 % fewer executions per second than a blind one: 1870 against 2030, the medians of seven campaigns of each kind that took turns. That is about 40 µs for each execution. It was also about 40 µs in 0.3.0, where an execution took twice as long and the difference was 3 %.
- *For each new entry*, calibration: it is run 5 times in all, which are 4 executions more than the one that found it. They count for the budget. With `--trim`, then comes [trimming](#trimming), up to 512 more.
- *Once*, the greeting, which is one more start of the target.
- *On the disk*, two files for each entry, the input and its lineage. The campaign of the [README](../README.md#try-it), with 4 entries besides the seed and one finding, leaves 17 files, which take 132 KiB.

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

They are subcommands of `xtask`, and CI runs them on every change, except for the two that say otherwise.

**`cargo xtask layers`** reads the description of the workspace from `cargo metadata`, and the lints and attributes from the files, and applies the rules above. `cargo xtask layers --list <layer>` prints the crates of a layer. CI uses it to build every `pure` crate for `x86_64-unknown-none`, a target without a standard library, and to type-check them for Windows and macOS.

**`cargo xtask doc-style`** checks the convention of [ADR 0008](adr/0008-documentation-tags-inside-rustdoc.md): the header of every Rust, C, shell, Python and Docker file and of every workflow, and the tags in the documentation of Rust items. It does not check the comments of C functions.

**`cargo xtask binaries`** fails if a file of the repository starts with the magic number of ELF: programs, libraries and object files are built and not committed.

**`cargo xtask proto-header`** writes the C header of the runtime from the definitions in `splicefuzz-proto`. With `--check` it fails if the file is out of date.

**`cargo xtask runtime`** compiles each file of the runtime with `-Wall -Wextra -Wconversion -Werror`, with and without optimizations, and runs the analyzer of clang and clang-tidy on it, with the rules in [`.clang-tidy`](../.clang-tidy). It needs the development image.

**`cargo xtask mutants`** changes the code that decides without a crash, one line at a time, and fails if no test notices. It takes minutes, so CI only runs it for the lines that a pull request changes, and for all of them once a week. The files and the results are in [`mutation-testing.md`](mutation-testing.md).

**`cargo xtask coverage-plot`** is not a check. It draws the positions that a campaign saw, from its log, as the picture in [`roadblocks.md`](roadblocks.md).

**`cargo xtask unsafe-ledger`** writes [`docs/unsafe.md`](unsafe.md), the list of all `unsafe` code of the `system` crate with the reason why each piece is correct. With `--check` it fails if the file is out of date. In both modes it fails if a piece has no reason:

- An unsafe block, `impl`, `extern` block or attribute needs a `// SAFETY:` comment directly above it, or above the statement it is in. One comment justifies one piece.
- An `unsafe fn` needs a `# Safety` section or `@pre` tags in its documentation. An `unsafe trait` can have either form.
- A reason has at least 20 characters. That refuses "ok" and "see above", and nothing more: whether the reason is true is decided in review.
- `unsafe` inside a macro is refused, because the parser cannot see what it belongs to.
